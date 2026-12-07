//! Backend-level endpoint-selection contract tests.
//!
//! Rig regression (2026-11-26): the blindbit-regtest build reports
//! `tweaks_cut_through_with_dust_filter: false` and
//! `tweaks_full_with_dust_filter: false` but `tweaks_full_basic: true`.
//! The backend nevertheless called the cut-through `/tweaks` endpoint with
//! `?dustLimit=600`, got a silent `[]`, and the scan reported "complete,
//! 0 tweaks" — the wallet stayed blind on a fully indexed server.
//!
//! Contract: the backend consults `/info` and uses the strongest tweaks
//! endpoint the server actually supports, omitting the dustLimit query when
//! the server reports no dust-filter support.

mod support;

use backend_blindbit_v1::BlindbitBackend;
use bitcoin::Amount;
use bitcoin::absolute::Height;
use futures::StreamExt as _;
use spdk_core::chain::{BoxedBlockData, ChainBackend as _};
use support::Route;

const TWEAK: &str = "03419c05e3cf33db05aea9a162cf5cef8caa89f984d3fe40950d24bb01aa92d724";
const BLOCK_HASH: &str = "0000007d60f5ffc47975418ac8331c0ea52cf551730ef7ead7ff9082a536f13c";
const HEIGHT: u32 = 10_932;

fn info_body() -> String {
    // Verbatim flags from the rig's blindbit-regtest /info (2026-11-26).
    "{\"network\":\"regtest\",\"height\":15167,\"tweaks_only\":false,\
     \"tweaks_full_basic\":true,\"tweaks_full_with_dust_filter\":false,\
     \"tweaks_cut_through_with_dust_filter\":false}"
        .to_owned()
}

fn filter_body_with_data(data: &str) -> String {
    format!(
        "{{\"block_hash\":\"{BLOCK_HASH}\",\"block_height\":{HEIGHT},\"data\":\"{data}\",\"filter_type\":1}}"
    )
}

/// Serialized GCS filter whose leading BIP158 varint item count is `n`
/// (single-byte varint, valid for n < 128).
fn filter_body_with_count(n: u8) -> String {
    filter_body_with_data(&format!("{n:02x}"))
}

fn filter_body() -> String {
    // One tweak is served from the full index below, so the filter must
    // agree: item count 1 (varint "01").
    filter_body_with_count(1)
}

/// /info body of a cut-through-only server.
fn cutthrough_info_body() -> String {
    "{\"network\":\"regtest\",\"height\":15167,\"tweaks_only\":false,\
     \"tweaks_full_basic\":false,\"tweaks_full_with_dust_filter\":false,\
     \"tweaks_cut_through_with_dust_filter\":true}"
        .to_owned()
}

/// Route set for the per-block filter/tweak consistency contract tests.
fn consistency_routes(
    info: String,
    tweaks_body: &str,
    tweak_index_body: &str,
    new_utxos_data: &str,
) -> Vec<(&'static str, Route)> {
    vec![
        ("/info", Route::Static(200, info)),
        ("/tweaks", Route::Static(200, tweaks_body.to_owned())),
        (
            "/tweak-index",
            Route::Static(200, tweak_index_body.to_owned()),
        ),
        (
            "/filter/new-utxos",
            Route::Static(200, filter_body_with_data(new_utxos_data)),
        ),
        (
            "/filter/spent",
            Route::Static(200, filter_body_with_data(new_utxos_data)),
        ),
    ]
}

/// Scan the single HEIGHT block against the given mock routes.
async fn scan_one_block(
    routes: Vec<(&'static str, Route)>,
) -> (Vec<anyhow::Result<BoxedBlockData>>, Vec<String>) {
    let (server, port) = support::spawn(routes);
    let backend = BlindbitBackend::new(&format!("http://127.0.0.1:{port}")).expect("backend");
    let range = Height::from_consensus(HEIGHT).unwrap()..=Height::from_consensus(HEIGHT).unwrap();
    let items: Vec<anyhow::Result<BoxedBlockData>> = backend
        .get_block_data_for_range(range, Amount::from_sat(600), true)
        .collect()
        .await;
    (items, server.requests())
}

fn routes() -> Vec<(&'static str, Route)> {
    vec![
        ("/info", Route::Static(200, info_body())),
        // The rig's cut-through endpoint silently serves an empty list.
        ("/tweaks", Route::Static(200, "[]".to_owned())),
        (
            "/tweak-index",
            Route::DustLimitRejected(format!("[\"{TWEAK}\"]")),
        ),
        ("/filter/new-utxos", Route::Static(200, filter_body())),
        ("/filter/spent", Route::Static(200, filter_body())),
    ]
}

/// Dana scans with cut-through enabled and the default dustLimit of 600 sats.
/// On a full-index server without dust-filter support the scan must still
/// find the block's tweaks via the full index, with no dustLimit query.
#[tokio::test]
async fn cutthrough_scan_on_full_index_server_finds_index_tweaks() {
    let (server, port) = support::spawn(routes());
    let backend = BlindbitBackend::new(&format!("http://127.0.0.1:{port}")).expect("backend");

    let range = Height::from_consensus(HEIGHT).unwrap()..=Height::from_consensus(HEIGHT).unwrap();
    let items: Vec<_> = backend
        .get_block_data_for_range(range, Amount::from_sat(600), true)
        .collect()
        .await;

    assert_eq!(items.len(), 1, "exactly one block in range");
    let block = items[0]
        .as_ref()
        .unwrap_or_else(|e| panic!("block fetch failed: {e:#}"));
    assert_eq!(
        block.tweaks().len(),
        1,
        "expected the funding tweak from the full index — 0 tweaks here is \
         the exact silent blindness observed on the rig"
    );

    let requests = server.requests();
    assert!(
        !requests.iter().any(|r| r.starts_with("/tweaks/")),
        "cut-through endpoint must not be used when /info reports no \
         cut-through support; requests: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|r| r.starts_with("/tweak-index/") && !r.contains("dustLimit=")),
        "the full index must be fetched without a dustLimit query when the \
         server reports no dust-filter support; requests: {requests:?}"
    );
}

/// A server that supports neither the cut-through endpoint nor any full index
/// must fail loudly, not scan an empty chain.
#[tokio::test]
async fn unsupported_server_configuration_fails_loudly() {
    let (_server, port) = support::spawn(vec![(
        "/info",
        Route::Static(
            200,
            "{\"network\":\"regtest\",\"height\":15167,\"tweaks_only\":false,\
             \"tweaks_full_basic\":false,\"tweaks_full_with_dust_filter\":false,\
             \"tweaks_cut_through_with_dust_filter\":false}"
                .to_owned(),
        ),
    )]);
    let backend = BlindbitBackend::new(&format!("http://127.0.0.1:{port}")).expect("backend");

    let range = Height::from_consensus(HEIGHT).unwrap()..=Height::from_consensus(HEIGHT).unwrap();
    let items: Vec<_> = backend
        .get_block_data_for_range(range, Amount::from_sat(600), true)
        .collect()
        .await;

    let errors: Vec<String> = items
        .iter()
        .filter_map(|item| item.as_ref().err().map(|e| format!("{e:#}")))
        .collect();
    assert!(
        !errors.is_empty(),
        "a server with no usable tweaks endpoint must error per block, \
         never scan silently; items: {} of {}",
        errors.len(),
        items.len()
    );
    assert!(
        errors[0].contains("no usable tweaks endpoint"),
        "error should explain the server's capability gap, got: {}",
        errors[0]
    );
}

/// Card fix step 5, basic flavor, direction 1: the new-utxos filter carries
/// taproot output items (N>0) but /tweak-index serves nothing — the scan
/// must fail loudly, not silently scan a blind block.
#[tokio::test]
async fn basic_index_missing_tweaks_fails_loudly() {
    let routes = consistency_routes(info_body(), "[]", "[]", "02");
    let (items, _requests) = scan_one_block(routes).await;
    let err = items[0]
        .as_ref()
        .err()
        .expect("empty /tweak-index with non-empty filter must fail");
    assert!(
        err.to_string()
            .contains("tweaks missing for block with taproot outputs"),
        "unexpected error: {err:#}"
    );
}

/// Card fix step 5, basic flavor, direction 2: /tweak-index serves tweaks
/// but the new-utxos filter is empty (N=0) — inconsistent index data.
#[tokio::test]
async fn basic_index_extra_tweaks_fails_loudly() {
    let routes = consistency_routes(info_body(), "[]", format!("[\"{TWEAK}\"]").as_str(), "00");
    let (items, _requests) = scan_one_block(routes).await;
    let err = items[0]
        .as_ref()
        .err()
        .expect("tweaks without filter items must fail");
    assert!(
        err.to_string().contains("inconsistent index data"),
        "unexpected error: {err:#}"
    );
}

/// Cut-through flavor, direction 2: /tweaks serves tweaks while the filter
/// is empty (N=0) — inconsistent, no ambiguity possible without filter items.
#[tokio::test]
async fn cutthrough_extra_tweaks_with_empty_filter_fails_loudly() {
    let routes = consistency_routes(
        cutthrough_info_body(),
        format!("[\"{TWEAK}\"]").as_str(),
        "[]",
        "00",
    );
    let (items, _requests) = scan_one_block(routes).await;
    let err = items[0]
        .as_ref()
        .err()
        .expect("cut-through tweaks without filter items must fail");
    assert!(
        err.to_string().contains("inconsistent index data"),
        "unexpected error: {err:#}"
    );
}

/// Cut-through flavor, direction 1, indexed block whose SP-relevant tweaks
/// are all cut away (already spent at tip, or below the dust limit): /tweaks
/// is empty while the filter has items, and the /tweak-index cross-check
/// finds the block's tweaks. This is the rig's block-554 shape (`t_addefa49`):
/// a HEALTHY backend, which must scan clean instead of fail-fast.
#[tokio::test]
async fn cutthrough_cutaway_block_with_indexed_tweaks_scans_clean() {
    let routes = consistency_routes(
        cutthrough_info_body(),
        "[]",
        format!("[\"{TWEAK}\"]").as_str(),
        "01",
    );
    let (items, requests) = scan_one_block(routes).await;
    let block = items[0]
        .as_ref()
        .unwrap_or_else(|e| panic!("indexed block must scan clean: {e:#}"));
    assert_eq!(
        block.tweaks().len(),
        0,
        "cut-through legitimately serves no tweaks here"
    );
    assert!(
        requests.iter().any(|r| r.starts_with("/tweak-index")),
        "the /tweak-index cross-check must have been consulted; requests: {requests:?}"
    );
}

/// Cut-through flavor, direction 1, unindexed block: /tweaks is empty, the
/// filter has items, and the /tweak-index cross-check is ALSO empty — the
/// filter counts taproot outputs the index does not know about: the backend
/// is lying about its capabilities and the scan must fail loudly.
#[tokio::test]
async fn cutthrough_unindexed_block_fails_loudly() {
    let routes = consistency_routes(cutthrough_info_body(), "[]", "[]", "02");
    let (items, requests) = scan_one_block(routes).await;
    let err = items[0]
        .as_ref()
        .err()
        .expect("empty /tweak-index on a filter-covered block must fail");
    assert!(
        err.to_string().contains("backend lying about capabilities"),
        "unexpected error: {err:#}"
    );
    assert!(
        requests.iter().any(|r| r.starts_with("/tweak-index")),
        "the /tweak-index cross-check must have been consulted; requests: {requests:?}"
    );
}

/// /info body of a dust-filtered full-index server (no cut-through).
fn dustfiltered_info_body() -> String {
    "{\"network\":\"regtest\",\"height\":15167,\"tweaks_only\":false,\
     \"tweaks_full_basic\":false,\"tweaks_full_with_dust_filter\":true,\
     \"tweaks_cut_through_with_dust_filter\":false}"
        .to_owned()
}

/// Full-index-with-dust flavor, direction 1, honest all-dust block: the
/// dust-filtered /tweak-index is empty while the filter has items, but the
/// UNFILTERED cross-check finds the block's tweaks — every output is below
/// the dust limit; legitimate, must scan clean.
#[tokio::test]
async fn dustfiltered_all_dust_block_with_indexed_tweaks_scans_clean() {
    let routes = vec![
        ("/info", Route::Static(200, dustfiltered_info_body())),
        (
            "/tweak-index",
            Route::ByDustLimit {
                with_dust_limit: "[]".to_owned(),
                without_dust_limit: format!("[\"{TWEAK}\"]"),
            },
        ),
        (
            "/filter/new-utxos",
            Route::Static(200, filter_body_with_data("01")),
        ),
        (
            "/filter/spent",
            Route::Static(200, filter_body_with_data("01")),
        ),
    ];
    let (items, requests) = scan_one_block(routes).await;
    let block = items[0]
        .as_ref()
        .unwrap_or_else(|e| panic!("all-dust block must scan clean: {e:#}"));
    assert_eq!(block.tweaks().len(), 0, "no tweaks for all-dust block");
    assert!(
        requests.iter().any(|r| r.starts_with("/tweak-index")),
        "the unfiltered /tweak-index cross-check must have been consulted; requests: {requests:?}"
    );
}

/// Full-index-with-dust flavor, direction 1, unindexed block: both the
/// dust-filtered and the unfiltered /tweak-index are empty while the filter
/// has items — the filter counts outputs the index does not know about: the
/// backend is lying about its capabilities.
#[tokio::test]
async fn dustfiltered_unindexed_block_fails_loudly() {
    let routes = vec![
        ("/info", Route::Static(200, dustfiltered_info_body())),
        (
            "/tweak-index",
            Route::ByDustLimit {
                with_dust_limit: "[]".to_owned(),
                without_dust_limit: "[]".to_owned(),
            },
        ),
        (
            "/filter/new-utxos",
            Route::Static(200, filter_body_with_data("02")),
        ),
        (
            "/filter/spent",
            Route::Static(200, filter_body_with_data("02")),
        ),
    ];
    let (items, _requests) = scan_one_block(routes).await;
    let err = items[0]
        .as_ref()
        .err()
        .expect("unindexed block must fail loudly");
    assert!(
        err.to_string().contains("backend lying about capabilities"),
        "unexpected error: {err:#}"
    );
}
