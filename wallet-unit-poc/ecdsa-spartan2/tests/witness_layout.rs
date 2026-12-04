//! Re-derive the hardcoded witness offsets from the circuits' `.sym` files.
//!
//! `normalizedClaimValues` are private signals, so their witness positions are
//! assigned by the Circom compiler rather than fixed by the template parameters,
//! and they shift whenever the circuit changes. The offsets are hardcoded (in
//! `CircuitSize::claim_values_witness_start` and `MDOC_CLAIM_VALUES_WITNESS_START`)
//! because reading a ~200 MB `.sym` at runtime is not viable — these tests are
//! what keep the constants honest.
//!
//! Skipped when a circuit has not been compiled.

use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::PathBuf,
};

use ecdsa_spartan2::{
    circuit_size::CircuitSize,
    utils::{
        calculate_jwt_output_indices, calculate_mdoc_output_indices,
        calculate_show_witness_indices, ShowVariant, MDOC_CLAIM_IDENTIFIER_HASHES_WITNESS_START,
        MDOC_CLAIM_VALUES_WITNESS_START, SHOW_ISSUER_ROOT_INDEX,
    },
};

const MDOC_MAX_CLAIMS: usize = 4;

fn sym_path(circuit: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("circom/build")
        .join(circuit)
        .join(format!("{circuit}.sym"))
}

/// Map `main.<name>` to its witness index, for the signals named in `wanted`.
///
/// `.sym` lines are `symbol_index,witness_index,node_id,name`; a witness index
/// of `-1` means the optimizer removed the signal. Stops as soon as every
/// requested signal is found, so it reads only the `main.*` prefix rather than
/// the whole file.
fn witness_indices(circuit: &str, wanted: &[String]) -> Option<Vec<usize>> {
    let file = File::open(sym_path(circuit)).ok()?;
    let mut found: Vec<Option<usize>> = vec![None; wanted.len()];

    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let mut parts = line.splitn(4, ',');
        let (_, w_idx, _, name) = match (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
            _ => continue,
        };

        if let Some(slot) = wanted.iter().position(|w| w == name) {
            let idx: i64 = w_idx.parse().ok()?;
            assert!(
                idx >= 0,
                "{circuit}: {name} was optimized out of the witness (index -1); \
                 the shared-witness binding cannot read it"
            );
            found[slot] = Some(idx as usize);
            if found.iter().all(Option::is_some) {
                break;
            }
        }
    }

    found.into_iter().collect()
}

#[test]
fn jwt_claim_value_offsets_match_sym() {
    let mut checked = 0;

    for size in CircuitSize::ALL {
        let layout = calculate_jwt_output_indices(size);
        let wanted: Vec<String> = (0..layout.claim_values_len)
            .map(|i| format!("main.normalizedClaimValues[{i}]"))
            .chain([
                "main.KeyBindingX".into(),
                "main.KeyBindingY".into(),
                "main.RevocationValue[0]".into(),
                "main.RevocationValue[1]".into(),
            ])
            .collect();

        let Some(actual) = witness_indices(size.circuit_name(), &wanted) else {
            eprintln!("skipping {size}: circuit not compiled");
            continue;
        };
        checked += 1;

        let expected: Vec<usize> = layout
            .claim_values_range()
            .chain([
                layout.keybinding_x_index,
                layout.keybinding_y_index,
                layout.revocation_value_index,
                layout.revocation_value_index + 1,
            ])
            .collect();

        assert_eq!(
            actual, expected,
            "{size}: witness layout drifted from the compiled circuit. \
             Recompile happened without updating \
             CircuitSize::claim_values_witness_start (and the matching \
             CLAIM_VALUES_WITNESS_START in openac-sdk/src/sizing.ts)."
        );

        // Only the normalization flags are public (2n inputs, no outputs): claim
        // values would reveal the attribute, the device key would link
        // presentations and the issuer key would reveal the issuer.
        assert_eq!(
            layout.num_public(),
            2 * layout.claim_values_len,
            "{size}: JWT public IO must be exactly decodeFlags + claimFormats"
        );
        for idx in layout.shared_witness_indices() {
            assert!(
                idx > layout.num_public(),
                "{size}: witness[{idx}] is inside the public IO"
            );
        }
    }

    assert!(checked > 0, "no JWT circuits compiled; nothing verified");
}

#[test]
fn mdoc_claim_value_offsets_match_sym() {
    let layout = calculate_mdoc_output_indices(MDOC_MAX_CLAIMS);
    let wanted: Vec<String> = (0..MDOC_MAX_CLAIMS)
        .map(|i| format!("main.normalizedClaimValues[{i}]"))
        .chain((0..MDOC_MAX_CLAIMS).map(|i| format!("main.claimIdentifierHashes[{i}]")))
        .chain([
            "main.validUntilDate".into(),
            "main.deviceKeyX".into(),
            "main.deviceKeyY".into(),
        ])
        .collect();

    let Some(actual) = witness_indices("mdoc", &wanted) else {
        eprintln!("skipping mdoc: circuit not compiled");
        return;
    };

    let expected: Vec<usize> = layout
        .claim_values_range()
        .chain(
            layout.claim_identifier_hashes_start
                ..layout.claim_identifier_hashes_start + MDOC_MAX_CLAIMS,
        )
        .chain([
            layout.valid_until_index,
            layout.device_key_x_index,
            layout.device_key_y_index,
        ])
        .collect();

    assert_eq!(
        actual, expected,
        "mdoc witness layout drifted; update MDOC_CLAIM_VALUES_WITNESS_START, \
         MDOC_CLAIM_IDENTIFIER_HASHES_WITNESS_START and MDOC_DEVICE_KEY_WITNESS_START"
    );
    assert_eq!(layout.claim_values_start, MDOC_CLAIM_VALUES_WITNESS_START);
    assert_eq!(
        layout.claim_identifier_hashes_start,
        MDOC_CLAIM_IDENTIFIER_HASHES_WITNESS_START
    );

    for idx in layout.claim_values_range() {
        assert!(
            idx > layout.num_public(),
            "mdoc: normalizedClaimValues[..] is inside the public IO"
        );
    }

    // The device key is a per-credential constant that survives reblinding, so
    // publishing it would let two verifiers correlate every presentation from one
    // credential. Same assertion the JWT layout makes for KeyBindingX/Y.
    for idx in [layout.device_key_x_index, layout.device_key_y_index] {
        assert!(
            idx > layout.num_public(),
            "mdoc: deviceKey is inside the public IO — unlinkability is broken"
        );
    }
}

#[test]
fn show_claim_value_offsets_match_sym() {
    let n_claims = CircuitSize::default().n_claims();

    for variant in [ShowVariant::Jwt, ShowVariant::Mdoc] {
        let layout = calculate_show_witness_indices(n_claims, variant);
        let mut wanted: Vec<String> = (0..n_claims)
            .map(|i| format!("main.claimValues[{i}]"))
            .chain([
                "main.expressionResult".into(),
                "main.deviceKeyX".into(),
                "main.deviceKeyY".into(),
            ])
            .collect();
        let mut expected: Vec<usize> = layout
            .claim_values_range()
            .chain([
                layout.expression_result_index,
                layout.device_key_x_index,
                layout.device_key_y_index,
            ])
            .collect();
        if let Some(i) = layout.revocation_value_index {
            wanted.extend([
                "main.revocationValue[0]".into(),
                "main.revocationValue[1]".into(),
            ]);
            expected.extend([i, i + 1]);
        }

        let Some(actual) = witness_indices(variant.circuit_name(), &wanted) else {
            eprintln!("skipping {}: circuit not compiled", variant.circuit_name());
            continue;
        };

        assert_eq!(
            actual, expected,
            "{} witness layout drifted from the compiled circuit; \
             calculate_show_witness_indices is stale",
            variant.circuit_name()
        );

        for idx in layout.shared_witness_indices() {
            assert!(
                idx > layout.num_public(),
                "{}: a shared signal is inside the public IO",
                variant.circuit_name()
            );
        }
    }
}

/// Issuer hiding: the issuer key is private in every credential circuit and
/// travels to Show through the shared segment, and Show outputs the root.
#[test]
fn issuer_hiding_offsets_match_sym() {
    let key = |x: usize| vec![x, x + 1];
    let names = || vec!["main.pubKeyX".to_string(), "main.pubKeyY".to_string()];
    let mut checked = 0;

    for size in CircuitSize::ALL {
        let layout = calculate_jwt_output_indices(size);
        if let Some(actual) = witness_indices(size.circuit_name(), &names()) {
            assert_eq!(actual, key(layout.issuer_key_x_index), "{size}: issuer key moved");
            assert!(layout.issuer_key_x_index > layout.num_public());
            checked += 1;
        }
    }

    let mdoc = calculate_mdoc_output_indices(MDOC_MAX_CLAIMS);
    if let Some(actual) = witness_indices("mdoc", &names()) {
        assert_eq!(actual, key(mdoc.issuer_key_x_index), "mdoc: issuer key moved");
        assert!(mdoc.issuer_key_x_index > mdoc.num_public());
        checked += 1;
    }

    for variant in [ShowVariant::Jwt, ShowVariant::Mdoc] {
        let show = calculate_show_witness_indices(CircuitSize::default().n_claims(), variant);
        let wanted: Vec<String> = [
            "main.issuerRoot[0]",
            "main.issuerRoot[1]",
            "main.issuerKeyX",
            "main.issuerKeyY",
        ]
        .map(String::from)
        .to_vec();
        if let Some(actual) = witness_indices(variant.circuit_name(), &wanted) {
            let mut expected = key(SHOW_ISSUER_ROOT_INDEX);
            expected.extend(key(show.issuer_key_x_index));
            assert_eq!(
                actual,
                expected,
                "{}: issuer root/key moved",
                variant.circuit_name()
            );
            checked += 1;
        }
    }

    assert!(checked > 0, "no circuits compiled; nothing verified");
}
