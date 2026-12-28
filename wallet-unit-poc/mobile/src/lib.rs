use ecdsa_spartan2::{
    load_instance, load_proof, load_verifying_key, load_witness,
    paths::keys::{
        PREPARE_INSTANCE, PREPARE_PROOF, PREPARE_PROVING_KEY, PREPARE_VERIFYING_KEY,
        PREPARE_WITNESS, SHOW_INSTANCE, SHOW_PROOF, SHOW_PROVING_KEY, SHOW_VERIFYING_KEY,
        SHOW_WITNESS,
    },
    prover::{
        prove_circuit, prove_circuit_with_pk, reblind_with_loaded_data, try_verify_circuit,
        verify_circuit_with_loaded_data, verify_linked,
    },
    reblind_in_memory, save_keys,
    setup::{save_proof, setup_circuit_keys, setup_circuit_keys_no_save},
    CircuitSize, PathConfig, PrepareCircuit, ShowCircuit, Scalar, E,
};
use ff::Field;
use spartan2::r1cs::{R1CSWitness, SplitR1CSInstance};
use std::path::PathBuf;

// Initializes the shared UniFFI scaffolding and defines the `MoproError` enum.
mopro_ffi::app!();

mod flow;
mod statement;

const JWT_CIRCUIT_NAME: &str = "jwt";
const SHOW_CIRCUIT_NAME: &str = "show";

// ============================================================================
// Core Types
// ============================================================================

/// Result of a proving operation with timing and proof metadata
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ProofResult {
    pub prep_ms: u64,
    pub prove_ms: u64,
    pub total_ms: u64,
    pub proof_size_bytes: u64,
    pub comm_w_shared: String,
}

/// Timing and size of one presentation written by `reblind_presentation`
#[derive(Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ReblindResult {
    pub prepare_reblind_ms: u64,
    pub show_reblind_ms: u64,
    pub total_ms: u64,
    pub prepare_proof_bytes: u64,
    pub show_proof_bytes: u64,
    pub prepare_comm_w_shared: String,
    pub show_comm_w_shared: String,
}

/// Result of a complete benchmark run with timing and size metrics
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct BenchmarkResults {
    // Timing metrics (milliseconds)
    pub jwt_setup_ms: u64,
    pub show_setup_ms: u64,
    pub generate_blinds_ms: u64,
    pub prove_jwt_ms: u64,
    pub reblind_jwt_ms: u64,
    pub prove_show_ms: u64,
    pub reblind_show_ms: u64,
    /// Verifies with the in-memory keys from setup.
    pub verify_jwt_ms: u64,
    /// Verifies with the in-memory keys from setup.
    pub verify_show_ms: u64,
    // Verifying key load and first verify, from the key files saved earlier in the same run.
    // The OS page cache is usually warm, so the load is not a cold read from storage.
    pub jwt_vk_load_ms: u64,
    pub show_vk_load_ms: u64,
    pub verify_jwt_first_ms: u64,
    pub verify_show_first_ms: u64,
    // Size metrics (bytes)
    pub jwt_proving_key_bytes: u64,
    pub jwt_verifying_key_bytes: u64,
    pub show_proving_key_bytes: u64,
    pub show_verifying_key_bytes: u64,
    pub jwt_proof_bytes: u64,
    pub show_proof_bytes: u64,
    pub jwt_witness_bytes: u64,
    pub show_witness_bytes: u64,
}

impl BenchmarkResults {
    /// Format bytes into human-readable size string
    pub fn format_size(bytes: u64) -> String {
        if bytes < 1024 {
            format!("{} B", bytes)
        } else if bytes < 1024 * 1024 {
            format!("{:.2} KB", bytes as f64 / 1024.0)
        } else {
            format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
        }
    }
}

/// Errors that can occur during ZK proof operations
#[derive(Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum ZkProofError {
    FileNotFound { message: String },
    ProofGenerationFailed { message: String },
    VerificationFailed { message: String },
    InvalidInput { message: String },
    SetupRequired { message: String },
    IoError { message: String },
}

impl std::fmt::Display for ZkProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZkProofError::FileNotFound { message } => write!(f, "File not found: {}", message),
            ZkProofError::ProofGenerationFailed { message } => {
                write!(f, "Proof generation failed: {}", message)
            }
            ZkProofError::VerificationFailed { message } => {
                write!(f, "Verification failed: {}", message)
            }
            ZkProofError::InvalidInput { message } => write!(f, "Invalid input: {}", message),
            ZkProofError::SetupRequired { message } => write!(f, "Setup required: {}", message),
            ZkProofError::IoError { message } => write!(f, "IO error: {}", message),
        }
    }
}

impl std::error::Error for ZkProofError {}

/// Text of an error that crossed the Flutter bridge, where it arrives as an
/// opaque handle whose `toString` says nothing.
pub fn zk_error_message(e: &ZkProofError) -> String {
    e.to_string()
}

impl From<std::io::Error> for ZkProofError {
    fn from(e: std::io::Error) -> Self {
        ZkProofError::IoError {
            message: e.to_string(),
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Create a PathConfig for the given documents path (mobile environment).
fn make_config(documents_path: &str) -> PathConfig {
    PathConfig {
        base_dir: documents_path.into(),
        is_mobile: true,
        circuit_size: CircuitSize::Kb2,
    }
}

// ============================================================================
// Setup Operations
// ============================================================================

/// Setup JWT circuit keys
/// Generates proving and verifying keys for the JWT circuit
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn setup_jwt_keys(documents_path: String) -> Result<String, ZkProofError> {
    let config = make_config(&documents_path);
    let circuit = PrepareCircuit::new(config.clone(), None);

    let start = std::time::Instant::now();
    setup_circuit_keys(
        circuit,
        config.key_path(PREPARE_PROVING_KEY),
        config.key_path(PREPARE_VERIFYING_KEY),
    );
    let elapsed_ms = start.elapsed().as_millis();

    Ok(format!(
        "JWT circuit keys setup completed in {}ms",
        elapsed_ms
    ))
}

/// Setup Show circuit keys
/// Generates proving and verifying keys for the Show circuit
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn setup_show_keys(documents_path: String) -> Result<String, ZkProofError> {
    let config = make_config(&documents_path);
    let circuit = ShowCircuit::new(config.clone(), None);

    let start = std::time::Instant::now();
    setup_circuit_keys(
        circuit,
        config.key_path(SHOW_PROVING_KEY),
        config.key_path(SHOW_VERIFYING_KEY),
    );
    let elapsed_ms = start.elapsed().as_millis();

    Ok(format!(
        "Show circuit keys setup completed in {}ms",
        elapsed_ms
    ))
}

// ============================================================================
// Prove Operations
// ============================================================================

/// Generate JWT circuit proof
/// Runs prep_prove + prove phases using existing keys
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn prove_jwt(documents_path: String) -> Result<ProofResult, ZkProofError> {
    let config = make_config(&documents_path);
    let input_dir =
        PathBuf::from(documents_path).join(format!("{}_input.json", JWT_CIRCUIT_NAME));

    if !input_dir.exists() {
        return Err(ZkProofError::FileNotFound {
            message: format!("{} input file not found", JWT_CIRCUIT_NAME),
        });
    }
    println!("input_dir: {}", input_dir.display());
    println!(
        "config: {}",
        config.artifact_path(PREPARE_INSTANCE).display()
    );
    println!(
        "key_path: {}",
        config.key_path(PREPARE_PROVING_KEY).display()
    );
    println!(
        "witness_path: {}",
        config.artifact_path(PREPARE_WITNESS).display()
    );
    println!(
        "proof_path: {}",
        config.artifact_path(PREPARE_PROOF).display()
    );

    let circuit = PrepareCircuit::new(config.clone(), Some(input_dir));

    let start = std::time::Instant::now();
    prove_circuit(
        circuit,
        config.key_path(PREPARE_PROVING_KEY),
        config.artifact_path(PREPARE_INSTANCE),
        config.artifact_path(PREPARE_WITNESS),
        config.artifact_path(PREPARE_PROOF),
    );
    let total_ms = start.elapsed().as_millis() as u64;

    // Get proof size and comm_W_shared
    let proof_size_bytes = get_proof_size(&config.artifact_path(PREPARE_PROOF))?;
    let comm_w_shared = extract_comm_w_shared(&config.artifact_path(PREPARE_INSTANCE))?;

    Ok(ProofResult {
        prep_ms: 0, // prover doesn't separate timing
        prove_ms: total_ms,
        total_ms,
        proof_size_bytes,
        comm_w_shared,
    })
}

/// Generate Show circuit proof
/// Runs prep_prove + prove phases using existing keys
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn prove_show(documents_path: String) -> Result<ProofResult, ZkProofError> {
    let config = make_config(&documents_path);
    let input_dir = PathBuf::from(documents_path).join(format!("{}_input.json", SHOW_CIRCUIT_NAME));

    if !input_dir.exists() {
        return Err(ZkProofError::FileNotFound {
            message: format!("{} input file not found", SHOW_CIRCUIT_NAME),
        });
    }

    println!("input_dir: {}", input_dir.display());
    println!(
        "config: {}",
        config.artifact_path(SHOW_INSTANCE).display()
    );
    println!(
        "key_path: {}",
        config.key_path(SHOW_PROVING_KEY).display()
    );
    println!(
        "witness_path: {}",
        config.artifact_path(SHOW_WITNESS).display()
    );
    println!(
        "proof_path: {}",
        config.artifact_path(SHOW_PROOF).display()
    );

    let circuit = ShowCircuit::new(config.clone(), Some(input_dir));

    let start = std::time::Instant::now();
    prove_circuit(
        circuit,
        config.key_path(SHOW_PROVING_KEY),
        config.artifact_path(SHOW_INSTANCE),
        config.artifact_path(SHOW_WITNESS),
        config.artifact_path(SHOW_PROOF),
    );
    let total_ms = start.elapsed().as_millis() as u64;

    // Get proof size and comm_W_shared
    let proof_size_bytes = get_proof_size(&config.artifact_path(SHOW_PROOF))?;
    let comm_w_shared = extract_comm_w_shared(&config.artifact_path(SHOW_INSTANCE))?;

    Ok(ProofResult {
        prep_ms: 0,
        prove_ms: total_ms,
        total_ms,
        proof_size_bytes,
        comm_w_shared,
    })
}

// ============================================================================
// Reblind Operations
// ============================================================================

/// Reblind the saved Prepare and Show proofs with fresh shared blinds and write
/// the new proofs. Call `prove_show` with the verifier's new nonce before each
/// presentation, because reblinding keeps the public values.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn reblind_presentation(documents_path: String) -> Result<ReblindResult, ZkProofError> {
    let config = make_config(&documents_path);
    let total = std::time::Instant::now();

    let missing = |what: &str, e: Box<dyn std::error::Error>| ZkProofError::FileNotFound {
        message: format!("Failed to load {what}: {e}"),
    };
    let prepare_instance = load_instance(config.artifact_path(PREPARE_INSTANCE))
        .map_err(|e| missing("prepare instance", e))?;
    let prepare_witness = load_witness(config.artifact_path(PREPARE_WITNESS))
        .map_err(|e| missing("prepare witness", e))?;
    let show_instance = load_instance(config.artifact_path(SHOW_INSTANCE))
        .map_err(|e| missing("show instance", e))?;
    let show_witness = load_witness(config.artifact_path(SHOW_WITNESS))
        .map_err(|e| missing("show witness", e))?;
    check_reblindable("prepare", &prepare_instance, &prepare_witness)?;
    check_reblindable("show", &show_instance, &show_witness)?;

    let rows = flow::shared_rows(
        prepare_instance.num_shared_rows(),
        show_instance.num_shared_rows(),
    )?;
    let blinds = flow::fresh_shared_blinds(rows);

    // Each proving key is dropped before the next one loads.
    let reblind = |key: &str, instance, witness| {
        let (pk, _) = flow::load_pk(&config.key_path(key).to_string_lossy())?;
        let start = std::time::Instant::now();
        let (proof, instance, _) = reblind_in_memory(&pk, instance, witness, &blinds)
            .map_err(flow::proving_failed)?;
        let ms = start.elapsed().as_millis() as u64;
        Ok::<_, ZkProofError>((proof, flow::comm_w_shared_hex(&instance), ms))
    };
    let (prepare_proof, prepare_comm_w_shared, prepare_reblind_ms) =
        reblind(PREPARE_PROVING_KEY, prepare_instance, prepare_witness)?;
    let (show_proof, show_comm_w_shared, show_reblind_ms) =
        reblind(SHOW_PROVING_KEY, show_instance, show_witness)?;

    let write = |name: &str, proof| {
        let path = config.artifact_path(name);
        save_proof(&path, proof).map_err(|e| ZkProofError::IoError {
            message: format!("Failed to save proof '{}': {e}", path.display()),
        })?;
        get_proof_size(&path)
    };
    let prepare_proof_bytes = write(PREPARE_PROOF, &prepare_proof)?;
    let show_proof_bytes = write(SHOW_PROOF, &show_proof)?;

    Ok(ReblindResult {
        prepare_reblind_ms,
        show_reblind_ms,
        total_ms: total.elapsed().as_millis() as u64,
        prepare_proof_bytes,
        show_proof_bytes,
        prepare_comm_w_shared,
        show_comm_w_shared,
    })
}

// ============================================================================
// Verify Operations
// ============================================================================

/// Verify the JWT (Prepare) proof alone.
///
/// A component-only check, not a presentation decision: it says nothing about
/// the Show proof, the link between the two, the policy result, or the
/// verifier's nonce, policy, issuer key and expected normalization. To accept a
/// credential, use `flow_verify` (or `flow::verify` with an expected statement).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_jwt(documents_path: String) -> Result<bool, ZkProofError> {
    let config = make_config(&documents_path);
    // Item 12: return the REAL result. verify_circuit panicked on an invalid
    // proof and this always returned Ok(true); try_verify_circuit returns a bool.
    Ok(try_verify_circuit(
        config.artifact_path(PREPARE_PROOF),
        config.key_path(PREPARE_VERIFYING_KEY),
    ))
}

/// Verify the Show proof alone.
///
/// A component-only check, not a presentation decision: it does not check the
/// Prepare proof, the link between the two, that the policy result is 1, or the
/// verifier's nonce, policy, issuer key and expected normalization. To accept a
/// credential, use `flow_verify` (or `flow::verify` with an expected statement).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_show(documents_path: String) -> Result<bool, ZkProofError> {
    let config = make_config(&documents_path);
    Ok(try_verify_circuit(
        config.artifact_path(SHOW_PROOF),
        config.key_path(SHOW_VERIFYING_KEY),
    ))
}

/// Check that both proofs verify, they commit to the same shared witness, and
/// the Show proof's `expressionResult` is 1.
///
/// This is NOT a presentation decision. It does not bind the verifier's nonce,
/// policy, trusted issuer key or expected claim normalization, so a credential
/// the attacker signed with their own key passes it, and a captured
/// presentation replays. To accept a credential, use `flow_verify` (or
/// `flow::verify` with an expected statement), which runs the statement checks.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_presentation(documents_path: String) -> Result<bool, ZkProofError> {
    let config = make_config(&documents_path);
    Ok(presentation_accepted(verify_presentation_files(&config)))
}

fn verify_presentation_files(config: &PathConfig) -> Option<(Vec<Scalar>, Vec<Scalar>)> {
    let prepare_proof = load_proof(config.artifact_path(PREPARE_PROOF)).ok()?;
    let prepare_vk = load_verifying_key(config.key_path(PREPARE_VERIFYING_KEY)).ok()?;
    let show_proof = load_proof(config.artifact_path(SHOW_PROOF)).ok()?;
    let show_vk = load_verifying_key(config.key_path(SHOW_VERIFYING_KEY)).ok()?;
    verify_linked(&prepare_proof, &prepare_vk, &show_proof, &show_vk)
}

/// `linked` is the output of a successful linked verification, `None` if
/// either proof failed or the two are not linked. Show public value 0 is
/// `expressionResult`.
fn presentation_accepted(linked: Option<(Vec<Scalar>, Vec<Scalar>)>) -> bool {
    linked.is_some_and(|(_, show)| show.first() == Some(&Scalar::ONE))
}

// ============================================================================
// In-memory Flow
// ============================================================================

/// Timing and shape of the Prepare proof the flow keeps for presentations
#[derive(Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct FlowPrepareResult {
    pub witness_ms: u64,
    pub prove_ms: u64,
    pub proof_bytes: u64,
    pub instance_bytes: u64,
    pub proof_fingerprint: String,
    pub comm_w_shared: String,
}

/// One presentation: reblinded Prepare and Show proofs, serialized
#[derive(Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct FlowPresentation {
    pub prepare_proof: Vec<u8>,
    pub show_proof: Vec<u8>,
    pub prepare_fingerprint: String,
    pub show_fingerprint: String,
    pub prepare_comm_w_shared: String,
    pub show_comm_w_shared: String,
    pub show_prove_ms: u64,
    pub prepare_reblind_ms: u64,
    pub show_reblind_ms: u64,
    pub total_ms: u64,
}

/// What the verifier expects, as decimal strings. `show_statement` is the Show
/// public values after `expressionResult`: the nonce hash, then the policy.
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct FlowExpectedStatement {
    pub prepare_public_values: Vec<String>,
    pub show_statement: Vec<String>,
}

/// `valid` covers proof validity and the statement checks. Whether the policy
/// holds is reported separately in `expression_result`.
#[derive(Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct FlowVerifyResult {
    pub valid: bool,
    pub expression_result: bool,
    pub proofs_linked: bool,
    pub issuer_trusted: bool,
    pub normalization_matches: bool,
    pub nonce_matches: bool,
    pub policy_matches: bool,
    pub issuer_key_x: String,
    pub issuer_key_y: String,
    pub vk_load_ms: u64,
    pub verify_ms: u64,
    pub failure: Option<String>,
}

/// Load the Prepare proving key from `path`; returns load time in ms.
/// Drops any kept Prepare proof, since it was made under the old key.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn load_prepare_key(path: String) -> Result<u64, ZkProofError> {
    flow::load_prepare_key(&path)
}

/// Load the Show proving key from `path` into the flow session; returns load
/// time in ms.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn load_show_key(path: String) -> Result<u64, ZkProofError> {
    flow::load_show_key(&path)
}

/// Prove Prepare from the circuit input at `input_path` with the loaded key and
/// keep the result for `flow_present`. Writes nothing under `documents_path`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn flow_prepare(
    documents_path: String,
    input_path: String,
) -> Result<FlowPrepareResult, ZkProofError> {
    flow::prepare(&documents_path, &input_path)
}

/// Prove Show from `show_input_path`, then reblind it and the kept Prepare
/// proof with fresh shared blinds. Each call yields an unlinkable pair.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn flow_present(
    documents_path: String,
    show_input_path: String,
) -> Result<FlowPresentation, ZkProofError> {
    flow::present(&documents_path, &show_input_path)
}

/// Verify both proofs and their link, then compare the public values with
/// `expected`. Missing verifying keys are read from `{documents_path}/keys/`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn flow_verify(
    documents_path: String,
    prepare_proof: Vec<u8>,
    show_proof: Vec<u8>,
    expected: FlowExpectedStatement,
) -> Result<FlowVerifyResult, ZkProofError> {
    flow::verify(&documents_path, &prepare_proof, &show_proof, &expected)
}

/// Drop every key and proof the flow session holds.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn flow_unload() {
    flow::unload()
}

// ============================================================================
// Benchmark Operations
// ============================================================================

/// Run complete benchmark pipeline for both JWT and Show circuits
/// Executes every step: setup, prove, reblind, and verify for both circuits
/// Returns comprehensive timing and size metrics
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn run_complete_benchmark(
    documents_path: String,
) -> Result<BenchmarkResults, ZkProofError> {
    let config = make_config(&documents_path);
    let jwt_input =
        PathBuf::from(&documents_path).join(format!("{}_input.json", JWT_CIRCUIT_NAME));
    let show_input =
        PathBuf::from(&documents_path).join(format!("{}_input.json", SHOW_CIRCUIT_NAME));

    // Step 1: Setup JWT Circuit
    let jwt_circuit = PrepareCircuit::new(config.clone(), Some(jwt_input.clone()));
    let start = std::time::Instant::now();
    let (jwt_pk, jwt_vk) = setup_circuit_keys_no_save(jwt_circuit);
    let jwt_setup_ms = start.elapsed().as_millis() as u64;

    // Save JWT keys after timing
    save_keys(
        config.key_path(PREPARE_PROVING_KEY),
        config.key_path(PREPARE_VERIFYING_KEY),
        &jwt_pk,
        &jwt_vk,
    )
    .map_err(|e| ZkProofError::IoError {
        message: format!("Failed to save JWT keys: {}", e),
    })?;

    // Step 2: Setup Show Circuit
    let show_circuit = ShowCircuit::new(config.clone(), Some(show_input.clone()));
    let start = std::time::Instant::now();
    let (show_pk, show_vk) = setup_circuit_keys_no_save(show_circuit);
    let show_setup_ms = start.elapsed().as_millis() as u64;

    // Save Show keys after timing
    save_keys(
        config.key_path(SHOW_PROVING_KEY),
        config.key_path(SHOW_VERIFYING_KEY),
        &show_pk,
        &show_vk,
    )
    .map_err(|e| ZkProofError::IoError {
        message: format!("Failed to save Show keys: {}", e),
    })?;

    // Step 3: Prove JWT Circuit
    let start = std::time::Instant::now();
    let jwt_circuit = PrepareCircuit::new(config.clone(), Some(jwt_input));
    prove_circuit_with_pk(
        jwt_circuit,
        &jwt_pk,
        config.artifact_path(PREPARE_INSTANCE),
        config.artifact_path(PREPARE_WITNESS),
        config.artifact_path(PREPARE_PROOF),
    );
    let prove_jwt_ms = start.elapsed().as_millis() as u64;

    // Step 4: Generate Shared Blinds and Reblind JWT
    // Load data before timing (file I/O should not be part of reblind benchmark)
    let jwt_instance = load_instance(config.artifact_path(PREPARE_INSTANCE)).map_err(|e| {
        ZkProofError::FileNotFound {
            message: format!("Failed to load jwt instance: {}", e),
        }
    })?;
    let jwt_witness = load_witness(config.artifact_path(PREPARE_WITNESS)).map_err(|e| {
        ZkProofError::FileNotFound {
            message: format!("Failed to load jwt witness: {}", e),
        }
    })?;
    let rows = jwt_instance.num_shared_rows();
    let start = std::time::Instant::now();
    let shared_blinds = flow::fresh_shared_blinds(rows);
    let generate_blinds_ms = start.elapsed().as_millis() as u64;

    let start = std::time::Instant::now();
    reblind_with_loaded_data(
        &jwt_pk,
        jwt_instance,
        jwt_witness,
        &shared_blinds,
        config.artifact_path(PREPARE_INSTANCE),
        config.artifact_path(PREPARE_WITNESS),
        config.artifact_path(PREPARE_PROOF),
    );
    let reblind_jwt_ms = start.elapsed().as_millis() as u64;

    // Step 5: Prove Show Circuit
    let start = std::time::Instant::now();
    let show_circuit = ShowCircuit::new(config.clone(), Some(show_input));
    prove_circuit_with_pk(
        show_circuit,
        &show_pk,
        config.artifact_path(SHOW_INSTANCE),
        config.artifact_path(SHOW_WITNESS),
        config.artifact_path(SHOW_PROOF),
    );
    let prove_show_ms = start.elapsed().as_millis() as u64;

    // Step 6: Reblind Show
    // Load data before timing (file I/O should not be part of reblind benchmark)
    let show_instance = load_instance(config.artifact_path(SHOW_INSTANCE)).map_err(|e| {
        ZkProofError::FileNotFound {
            message: format!("Failed to load show instance: {}", e),
        }
    })?;
    let show_witness = load_witness(config.artifact_path(SHOW_WITNESS)).map_err(|e| {
        ZkProofError::FileNotFound {
            message: format!("Failed to load show witness: {}", e),
        }
    })?;
    flow::shared_rows(shared_blinds.len(), show_instance.num_shared_rows())?;

    let start = std::time::Instant::now();
    reblind_with_loaded_data(
        &show_pk,
        show_instance,
        show_witness,
        &shared_blinds,
        config.artifact_path(SHOW_INSTANCE),
        config.artifact_path(SHOW_WITNESS),
        config.artifact_path(SHOW_PROOF),
    );
    let reblind_show_ms = start.elapsed().as_millis() as u64;

    // Step 7: Verify JWT
    // Load proof before timing (file I/O should not be part of verify benchmark)
    let jwt_proof = load_proof(config.artifact_path(PREPARE_PROOF)).map_err(|e| {
        ZkProofError::FileNotFound {
            message: format!("Failed to load jwt proof: {}", e),
        }
    })?;

    let start = std::time::Instant::now();
    verify_circuit_with_loaded_data(&jwt_proof, &jwt_vk);
    let verify_jwt_ms = start.elapsed().as_millis() as u64;

    // Step 8: Verify Show
    // Load proof before timing (file I/O should not be part of verify benchmark)
    let show_proof =
        load_proof(config.artifact_path(SHOW_PROOF)).map_err(|e| ZkProofError::FileNotFound {
            message: format!("Failed to load show proof: {}", e),
        })?;

    let start = std::time::Instant::now();
    verify_circuit_with_loaded_data(&show_proof, &show_vk);
    let verify_show_ms = start.elapsed().as_millis() as u64;

    // Step 9: Verifying key load and first verify, from the saved files
    // The in-memory keys are dropped first so only one copy is resident.
    drop(jwt_pk);
    drop(jwt_vk);
    let start = std::time::Instant::now();
    let jwt_vk = load_verifying_key(config.key_path(PREPARE_VERIFYING_KEY)).map_err(|e| {
        ZkProofError::FileNotFound {
            message: format!("Failed to load jwt verifying key: {}", e),
        }
    })?;
    let jwt_vk_load_ms = start.elapsed().as_millis() as u64;
    let start = std::time::Instant::now();
    verify_circuit_with_loaded_data(&jwt_proof, &jwt_vk);
    let verify_jwt_first_ms = start.elapsed().as_millis() as u64;

    drop(show_pk);
    drop(show_vk);
    let start = std::time::Instant::now();
    let show_vk = load_verifying_key(config.key_path(SHOW_VERIFYING_KEY)).map_err(|e| {
        ZkProofError::FileNotFound {
            message: format!("Failed to load show verifying key: {}", e),
        }
    })?;
    let show_vk_load_ms = start.elapsed().as_millis() as u64;
    let start = std::time::Instant::now();
    verify_circuit_with_loaded_data(&show_proof, &show_vk);
    let verify_show_first_ms = start.elapsed().as_millis() as u64;

    // Measure file sizes
    let jwt_proving_key_bytes = get_proof_size(&config.key_path(PREPARE_PROVING_KEY))?;
    let jwt_verifying_key_bytes = get_proof_size(&config.key_path(PREPARE_VERIFYING_KEY))?;
    let show_proving_key_bytes = get_proof_size(&config.key_path(SHOW_PROVING_KEY))?;
    let show_verifying_key_bytes = get_proof_size(&config.key_path(SHOW_VERIFYING_KEY))?;
    let jwt_proof_bytes = get_proof_size(&config.artifact_path(PREPARE_PROOF))?;
    let show_proof_bytes = get_proof_size(&config.artifact_path(SHOW_PROOF))?;
    let jwt_witness_bytes = get_proof_size(&config.artifact_path(PREPARE_WITNESS))?;
    let show_witness_bytes = get_proof_size(&config.artifact_path(SHOW_WITNESS))?;

    Ok(BenchmarkResults {
        jwt_setup_ms,
        show_setup_ms,
        generate_blinds_ms,
        prove_jwt_ms,
        reblind_jwt_ms,
        prove_show_ms,
        reblind_show_ms,
        verify_jwt_ms,
        verify_show_ms,
        jwt_vk_load_ms,
        show_vk_load_ms,
        verify_jwt_first_ms,
        verify_show_first_ms,
        jwt_proving_key_bytes,
        jwt_verifying_key_bytes,
        show_proving_key_bytes,
        show_verifying_key_bytes,
        jwt_proof_bytes,
        show_proof_bytes,
        jwt_witness_bytes,
        show_witness_bytes,
    })
}

// ============================================================================
// Inspection Operations
// ============================================================================

/// Hex shared witness commitment of a circuit's saved instance. The commitments
/// written by `reblind_presentation` are in its `ReblindResult`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn get_comm_w_shared(
    documents_path: String,
    circuit_type: String,
) -> Result<String, ZkProofError> {
    let config = make_config(&documents_path);
    let instance_path = match circuit_type.as_str() {
        "jwt" => config.artifact_path(PREPARE_INSTANCE),
        "show" => config.artifact_path(SHOW_INSTANCE),
        _ => {
            return Err(ZkProofError::InvalidInput {
                message: format!(
                    "Invalid circuit_type '{}'. Must be 'jwt' or 'show'",
                    circuit_type
                ),
            })
        }
    };

    extract_comm_w_shared(&instance_path)
}

// ============================================================================
// Internal Helper Functions
// ============================================================================

/// Reblinding panics unless the witness holds the instance's blind values.
fn check_reblindable(
    circuit: &str,
    instance: &SplitR1CSInstance<E>,
    witness: &R1CSWitness<E>,
) -> Result<(), ZkProofError> {
    let paired = instance
        .blind_vars_vals()
        .is_some_and(|blinds| blinds.iter().all(|b| witness.W.contains(b)));
    if !paired {
        return Err(ZkProofError::ProofGenerationFailed {
            message: format!(
                "{circuit} instance and witness cannot be reblinded together; prove again"
            ),
        });
    }
    Ok(())
}

/// Extract comm_W_shared from a saved instance file
fn extract_comm_w_shared(
    instance_path: impl AsRef<std::path::Path>,
) -> Result<String, ZkProofError> {
    let instance_path = instance_path.as_ref();
    let instance = load_instance(instance_path).map_err(|e| ZkProofError::FileNotFound {
        message: format!(
            "Failed to load instance from '{}': {}",
            instance_path.display(),
            e
        ),
    })?;

    Ok(flow::comm_w_shared_hex(&instance))
}

/// Get the size of a proof file in bytes
fn get_proof_size(proof_path: impl AsRef<std::path::Path>) -> Result<u64, ZkProofError> {
    let proof_path = proof_path.as_ref();
    let metadata = std::fs::metadata(proof_path).map_err(|e| ZkProofError::FileNotFound {
        message: format!(
            "Failed to get proof size from '{}': {}",
            proof_path.display(),
            e
        ),
    })?;

    Ok(metadata.len())
}

// ============================================================================
// Legacy Test Function
// ============================================================================

/// Test function for basic UniFFI integration
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn mopro_hello_world() -> String {
    "Hello, World!".to_string()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mopro_hello_world() {
        assert_eq!(mopro_hello_world(), "Hello, World!");
    }

    #[test]
    fn test_path_config_mobile() {
        let config = make_config("/app/Documents");
        assert_eq!(
            config.key_path(PREPARE_PROVING_KEY),
            PathBuf::from("/app/Documents/keys/prepare_proving.key")
        );
        assert_eq!(
            config.artifact_path(PREPARE_PROOF),
            PathBuf::from("/app/Documents/keys/prepare_proof.bin")
        );
    }

    #[test]
    fn test_make_config_uses_2k() {
        let config = make_config("/docs");
        assert_eq!(config.circuit_size, CircuitSize::Kb2);
        assert!(config.is_mobile);
    }

    fn linked(expression_result: u64) -> Option<(Vec<Scalar>, Vec<Scalar>)> {
        Some((vec![Scalar::ONE], vec![Scalar::from(expression_result)]))
    }

    #[test]
    fn presentation_accepted_when_linked_and_policy_true() {
        assert!(presentation_accepted(linked(1)));
    }

    #[test]
    fn presentation_rejected_when_policy_false() {
        assert!(!presentation_accepted(linked(0)));
        assert!(!presentation_accepted(linked(2)));
        assert!(!presentation_accepted(Some((vec![], vec![]))));
    }

    #[test]
    fn presentation_rejected_when_not_linked() {
        assert!(!presentation_accepted(None));
    }

    #[test]
    fn verify_presentation_false_for_missing_or_corrupt_proofs() {
        let dir = tempfile::tempdir().expect("temp dir");
        let docs = dir.path().to_string_lossy().into_owned();
        assert!(!verify_presentation(docs.clone()).unwrap());

        let config = make_config(&docs);
        for (name, kind) in [
            (PREPARE_PROOF, "proof"),
            (SHOW_PROOF, "proof"),
            (PREPARE_VERIFYING_KEY, "key"),
            (SHOW_VERIFYING_KEY, "key"),
        ] {
            let path = if kind == "proof" {
                config.artifact_path(name)
            } else {
                config.key_path(name)
            };
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"not a proof").unwrap();
        }
        assert!(!verify_presentation(docs.clone()).unwrap());
        assert!(!verify_jwt(docs.clone()).unwrap());
        assert!(!verify_show(docs).unwrap());
    }

    #[test]
    fn reblind_presentation_reports_missing_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        let docs = dir.path().to_string_lossy().into_owned();
        let r = reblind_presentation(docs.clone());
        assert!(matches!(r, Err(ZkProofError::FileNotFound { .. })));

        let config = make_config(&docs);
        assert!(!config.artifact_path(PREPARE_PROOF).exists());
        assert!(!config.artifact_path(SHOW_PROOF).exists());

        // A corrupt instance is an error, not a panic.
        let instance = config.artifact_path(PREPARE_INSTANCE);
        std::fs::create_dir_all(instance.parent().unwrap()).unwrap();
        std::fs::write(instance, b"not an instance").unwrap();
        let r = reblind_presentation(docs);
        assert!(matches!(r, Err(ZkProofError::FileNotFound { .. })));
    }

    #[test]
    fn test_invalid_circuit_type() {
        let result = get_comm_w_shared(".".to_string(), "invalid".to_string());
        assert!(matches!(result, Err(ZkProofError::InvalidInput { .. })));
    }
}

// ============================================================================
// E2E Tests
// ============================================================================

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    // Absolute path to this crate, set at compile time.
    const CRATE_DIR: &str = env!("CARGO_MANIFEST_DIR");

    fn circom_root() -> PathBuf {
        PathBuf::from(CRATE_DIR)
            .parent()
            .expect("CARGO_MANIFEST_DIR has no parent")
            .join("circom")
    }

    /// Builds a temp directory tree that matches the mobile app's document structure:
    ///
    ///   {temp}/circom/                          ← documents_path passed to Rust FFI
    ///     build/jwt/jwt_js/jwt.r1cs             ← jwt_2k r1cs, using mobile-style name
    ///     build/show/show_js/show.r1cs
    ///     jwt_input.json                        ← 2k JWT inputs (for prove_jwt + run_complete_benchmark)
    ///     show_input.json                       ← show inputs (for prove_show + run_complete_benchmark)
    ///
    /// Returns the documents_path string.
    fn setup_mobile_docs(path: &Path) -> String {
        let docs = path.join("circom");
        let circom = circom_root();

        let jwt_dir = docs.join("build/jwt/jwt_js");
        let show_dir = docs.join("build/show/show_js");
        fs::create_dir_all(&jwt_dir).expect("create jwt dir");
        fs::create_dir_all(&show_dir).expect("create show dir");

        fs::copy(
            circom.join("build/jwt_2k/jwt_2k_js/jwt_2k.r1cs"),
            jwt_dir.join("jwt.r1cs"),
        )
        .expect("copy jwt_2k.r1cs -> jwt.r1cs");
        fs::copy(
            circom.join("build/show/show_js/show.r1cs"),
            show_dir.join("show.r1cs"),
        )
        .expect("copy show.r1cs");

        // Both inputs come from one credential, so the two proofs link.
        let assets = PathBuf::from(CRATE_DIR).join("flutter/assets/circom");
        let jwt_2k_input = assets.join("jwt_input.json");
        let show_input = assets.join("show_input.json");

        fs::copy(&jwt_2k_input, docs.join("jwt_input.json"))
            .expect("copy jwt 2k input -> jwt_input.json");
        fs::copy(&show_input, docs.join("show_input.json"))
            .expect("copy show 2k input -> show_input.json");

        docs.to_string_lossy().into_owned()
    }

    /// Setup, prove and two reblinds of the same saved proofs:
    ///   setup_jwt → setup_show → prove_jwt → prove_show →
    ///   (reblind_presentation → verify_presentation) × 2
    #[test]
    #[ignore = "Long-running e2e (~5 min); needs scripts/prepare-assets.sh first; run with: cargo test -- --ignored e2e_full_workflow"]
    fn e2e_full_workflow() {
        let temp = tempfile::tempdir().expect("create temp dir");

        let docs = setup_mobile_docs(temp.path());
        let config = make_config(&docs);

        setup_jwt_keys(docs.clone()).expect("setup_jwt_keys");
        setup_show_keys(docs.clone()).expect("setup_show_keys");

        let pr = prove_jwt(docs.clone()).expect("prove_jwt");
        assert!(pr.proof_size_bytes > 0, "proof_size_bytes must be > 0");
        assert!(
            !pr.comm_w_shared.is_empty(),
            "comm_w_shared must be non-empty"
        );

        // Without a Show proof nothing is rewritten.
        let prepare_proof = fs::read(config.artifact_path(PREPARE_PROOF)).unwrap();
        let r = reblind_presentation(docs.clone());
        assert!(matches!(r, Err(ZkProofError::FileNotFound { .. })));
        assert_eq!(
            fs::read(config.artifact_path(PREPARE_PROOF)).unwrap(),
            prepare_proof
        );

        let sr = prove_show(docs.clone()).expect("prove_show");
        assert!(sr.proof_size_bytes > 0, "show proof_size_bytes must be > 0");
        assert!(
            !sr.comm_w_shared.is_empty(),
            "show comm_w_shared must be non-empty"
        );

        let present = || {
            let r = reblind_presentation(docs.clone()).expect("reblind_presentation");
            assert!(r.prepare_proof_bytes > 0 && r.show_proof_bytes > 0);
            assert_eq!(r.prepare_comm_w_shared, r.show_comm_w_shared);
            assert!(verify_presentation(docs.clone()).unwrap(), "must verify");
            r.prepare_comm_w_shared
        };
        let first = present();
        let second = present();
        assert_ne!(first, second, "each call must use fresh blinds");

        let proofs =
            || [PREPARE_PROOF, SHOW_PROOF].map(|p| fs::read(config.artifact_path(p)).unwrap());

        // A failure on the Show side leaves both proofs unchanged.
        let show_pk = config.key_path(SHOW_PROVING_KEY);
        let parked = show_pk.with_extension("parked");
        fs::rename(&show_pk, &parked).unwrap();
        let before = proofs();
        let r = reblind_presentation(docs.clone());
        assert!(matches!(r, Err(ZkProofError::FileNotFound { .. })));
        assert!(proofs() == before, "proofs must be unchanged");
        fs::rename(&parked, &show_pk).unwrap();

        // A half-written pair is rejected, and the next call repairs it.
        let show_proof = config.artifact_path(SHOW_PROOF);
        let writable = fs::metadata(&show_proof).unwrap().permissions();
        let mut readonly = writable.clone();
        readonly.set_readonly(true);
        fs::set_permissions(&show_proof, readonly).unwrap();
        let r = reblind_presentation(docs.clone());
        assert!(matches!(r, Err(ZkProofError::IoError { .. })), "{r:?}");
        assert!(!verify_presentation(docs.clone()).unwrap());
        fs::set_permissions(&show_proof, writable).unwrap();
        present();

        assert_eq!(
            get_comm_w_shared(docs.clone(), "jwt".to_string()).unwrap(),
            pr.comm_w_shared
        );
        assert_eq!(
            get_comm_w_shared(docs.clone(), "show".to_string()).unwrap(),
            sr.comm_w_shared
        );
        assert!(!config.artifact_path("shared_blinds.bin").exists());

        // An instance and witness from different proving runs are an error.
        let witness = config.artifact_path(PREPARE_WITNESS);
        let old_witness = fs::read(&witness).unwrap();
        prove_jwt(docs.clone()).expect("prove_jwt");
        fs::write(&witness, old_witness).unwrap();
        let before = proofs();
        let r = reblind_presentation(docs.clone());
        assert!(
            matches!(r, Err(ZkProofError::ProofGenerationFailed { .. })),
            "{r:?}"
        );
        assert!(proofs() == before, "proofs must be unchanged");
    }

    /// Complete benchmark pipeline — exercises every operation with precise timing.
    #[test]
    #[ignore = "Long-running e2e (~10 min); needs scripts/prepare-assets.sh first; run with: cargo test -- --ignored e2e_complete_benchmark"]
    fn e2e_complete_benchmark() {
        let temp = tempfile::tempdir().expect("create temp dir");
        let docs = setup_mobile_docs(temp.path());

        let r = run_complete_benchmark(docs.clone());
        assert!(r.is_ok(), "run_complete_benchmark failed: {:?}", r.err());

        let b = r.unwrap();
        let config = make_config(&docs);
        assert!(!config.artifact_path("shared_blinds.bin").exists());

        // The benchmark leaves reblinded instances, which cannot be reblinded again.
        let proofs =
            || [PREPARE_PROOF, SHOW_PROOF].map(|p| fs::read(config.artifact_path(p)).unwrap());
        let before = proofs();
        let again = reblind_presentation(docs.clone());
        assert!(
            matches!(&again, Err(ZkProofError::ProofGenerationFailed { message })
                if message.contains("prove again")),
            "{again:?}"
        );
        assert!(proofs() == before, "proofs must be unchanged");

        // Long-running operations must record positive ms timings.
        // generate_blinds is sub-millisecond so we only assert it doesn't panic.
        assert!(b.jwt_setup_ms > 0, "jwt_setup_ms must be > 0");
        assert!(b.show_setup_ms > 0, "show_setup_ms must be > 0");
        assert!(b.prove_jwt_ms > 0, "prove_jwt_ms must be > 0");
        assert!(b.reblind_jwt_ms > 0, "reblind_jwt_ms must be > 0");
        assert!(b.prove_show_ms > 0, "prove_show_ms must be > 0");
        assert!(b.reblind_show_ms > 0, "reblind_show_ms must be > 0");
        assert!(b.verify_jwt_ms > 0, "verify_jwt_ms must be > 0");
        assert!(b.verify_show_ms > 0, "verify_show_ms must be > 0");
        assert!(b.verify_jwt_first_ms > 0, "verify_jwt_first_ms must be > 0");
        assert!(
            b.verify_show_first_ms > 0,
            "verify_show_first_ms must be > 0"
        );
        for name in ["prepare_verifying.digest", "show_verifying.digest"] {
            let len = fs::metadata(Path::new(&docs).join("keys").join(name))
                .unwrap_or_else(|e| panic!("{} missing: {}", name, e))
                .len();
            assert_eq!(len, 32, "{} must be 32 bytes", name);
        }
        println!(
            "setup_ms jwt={} show={}; blinds={}; prove_ms jwt={} show={}; reblind_ms jwt={} show={}; \
             vk_load_ms jwt={} show={}; verify_first_ms jwt={} show={}; verify_ms jwt={} show={}",
            b.jwt_setup_ms,
            b.show_setup_ms,
            b.generate_blinds_ms,
            b.prove_jwt_ms,
            b.prove_show_ms,
            b.reblind_jwt_ms,
            b.reblind_show_ms,
            b.jwt_vk_load_ms,
            b.show_vk_load_ms,
            b.verify_jwt_first_ms,
            b.verify_show_first_ms,
            b.verify_jwt_ms,
            b.verify_show_ms
        );

        // All artifacts must be non-empty
        assert!(b.jwt_proof_bytes > 0, "jwt_proof_bytes must be > 0");
        assert!(b.show_proof_bytes > 0, "show_proof_bytes must be > 0");
        assert!(
            b.jwt_proving_key_bytes > 0,
            "jwt_proving_key_bytes must be > 0"
        );
        assert!(
            b.show_proving_key_bytes > 0,
            "show_proving_key_bytes must be > 0"
        );
        assert!(
            b.jwt_witness_bytes > 0,
            "jwt_witness_bytes must be > 0"
        );
        assert!(b.show_witness_bytes > 0, "show_witness_bytes must be > 0");
    }
}
