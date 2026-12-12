//! End-to-end example of using `tahiti-client` against a Tahiti service.
//!
//! Required environment variables:
//! - `TAHITI_URL`: HTTPS origin of the Tahiti service (for example `https://localhost:8443`)
//! - `TAHITI_CA_CERT`: path to the PEM CA bundle that issued the server certificate
//! - `TAHITI_CLIENT_CERT`: path to the client mTLS certificate chain (PEM)
//! - `TAHITI_CLIENT_KEY`: path to the client mTLS private key (PEM)
//! - `TAHITI_IMAGE`: digest-pinned sandbox image (`registry/repo@sha256:...`)
//!
//! Optional environment variables:
//! - `TAHITI_SANDBOX_ID`: sandbox identifier (defaults to `example-sandbox`)
//! - `TAHITI_KEY_EXCHANGE`: set to `classical` behind legacy middleboxes that drop
//!   hybrid `X25519MLKEM768` `ClientHello` records (defaults to `hybrid`)
//!
//! Run with:
//! ```sh
//! cargo run -p tahiti-client --example basic
//! ```

use std::{env, error::Error, fmt::Write as _, time::Duration};

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use sha2::{Digest as _, Sha256};
use tahiti_client::{Client, ClientIdentity, IdempotencyKey, KeyExchangePolicy};
use tahiti_protocol::{
    DirectoryCreateRequest, ExecRequest, FileListRequest, FileReadRequest, FileWriteRequest,
    LeaseRenewRequest, MAX_READ_BYTES, ProtocolVersion, SandboxSpec, SandboxState,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let url = required_env("TAHITI_URL")?;
    let root = CertificateDer::from_pem_file(required_env("TAHITI_CA_CERT")?)?;
    let chain = CertificateDer::pem_file_iter(required_env("TAHITI_CLIENT_CERT")?)?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(required_env("TAHITI_CLIENT_KEY")?)?;
    let image = required_env("TAHITI_IMAGE")?;
    let sandbox_id = env::var("TAHITI_SANDBOX_ID").unwrap_or_else(|_| "example-sandbox".to_owned());

    let policy = match env::var("TAHITI_KEY_EXCHANGE").as_deref() {
        Ok("classical") => KeyExchangePolicy::Classical,
        _ => KeyExchangePolicy::Hybrid,
    };

    // Build an mTLS TLS 1.3 client (hybrid X25519MLKEM768 by default).
    let client = Client::new_with_key_exchange(
        &url,
        &[root],
        Some(ClientIdentity::new(chain, key)),
        policy,
    )?
    .with_timeout(Duration::from_secs(60));

    let idempotency_key = IdempotencyKey::new(&format!("claim-{sandbox_id}"))?;
    let spec = SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: sandbox_id.clone(),
        image,
        scopes: vec![
            "process.exec".to_owned(),
            "fs.read".to_owned(),
            "fs.write".to_owned(),
        ],
    };

    // 1. Acquire a sandbox and replay with the same IdempotencyKey until Ready.
    let mut claim = client.create_sandbox(&idempotency_key, &spec).await?;
    while claim.state == SandboxState::Pending {
        tokio::time::sleep(Duration::from_secs(2)).await;
        claim = client.create_sandbox(&idempotency_key, &spec).await?;
    }
    if claim.state != SandboxState::Ready {
        let _released = client.release_sandbox(&idempotency_key, &sandbox_id).await;
        return Err(format!("sandbox entered unexpected state {:?}", claim.state).into());
    }
    println!(
        "sandbox {} ready under lease {}",
        claim.sandbox_id, claim.lease_id
    );

    // Run workspace/exec operations and always release the sandbox afterwards.
    let run_result = run_in_sandbox(&client, &sandbox_id, &claim.lease_id).await;
    let release_result = client.release_sandbox(&idempotency_key, &sandbox_id).await;

    run_result?;
    let status = release_result?;
    println!(
        "sandbox {} released ({:?})",
        status.sandbox_id, status.state
    );
    Ok(())
}

async fn run_in_sandbox(
    client: &Client,
    sandbox_id: &str,
    lease_id: &str,
) -> Result<(), Box<dyn Error>> {
    demonstrate_files(client, sandbox_id, lease_id).await?;
    demonstrate_exec_and_lease(client, sandbox_id, lease_id).await
}

async fn demonstrate_files(
    client: &Client,
    sandbox_id: &str,
    lease_id: &str,
) -> Result<(), Box<dyn Error>> {
    // 2. Create a directory and atomically write a file into /workspace.
    client
        .create_directory(
            lease_id,
            &DirectoryCreateRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox_id.to_owned(),
                path: "demo".to_owned(),
                parents: true,
                scopes: vec!["fs.write".to_owned()],
            },
        )
        .await?;

    let payload = b"hello from tahiti-client-rust\n";
    let write_result = client
        .write_file(
            lease_id,
            &FileWriteRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox_id.to_owned(),
                path: "demo/greeting.txt".to_owned(),
                size: u64::try_from(payload.len())?,
                sha256: sha256_hex(payload),
                overwrite: true,
                scopes: vec!["fs.write".to_owned()],
            },
            payload,
        )
        .await?;
    println!(
        "wrote {} bytes (sha256={})",
        write_result.size, write_result.sha256
    );

    // 3. Read the file back and list the directory.
    let read_result = client
        .read_file(
            lease_id,
            &FileReadRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox_id.to_owned(),
                path: "demo/greeting.txt".to_owned(),
                offset: 0,
                max_bytes: MAX_READ_BYTES,
                scopes: vec!["fs.read".to_owned()],
            },
        )
        .await?;
    let content = String::from_utf8_lossy(&read_result.decoded_data()?).into_owned();
    println!("read back: {}", content.trim_end());

    let listing = client
        .list_files(
            lease_id,
            &FileListRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox_id.to_owned(),
                path: Some("demo".to_owned()),
                scopes: vec!["fs.read".to_owned()],
            },
        )
        .await?;
    println!("entries in demo/: {}", listing.entries.len());
    Ok(())
}

async fn demonstrate_exec_and_lease(
    client: &Client,
    sandbox_id: &str,
    lease_id: &str,
) -> Result<(), Box<dyn Error>> {
    // 4. Execute a command directly (no shell) and inspect bounded v1.9 output.
    let exec_result = client
        .exec(
            lease_id,
            &ExecRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox_id.to_owned(),
                argv: vec!["/bin/cat".to_owned(), "greeting.txt".to_owned()],
                cwd: Some("demo".to_owned()),
                timeout_ms: 10_000,
                scopes: vec!["process.exec".to_owned()],
            },
        )
        .await?;
    match exec_result {
        Some(result) => {
            let stdout = String::from_utf8_lossy(&result.decoded_stdout()?).into_owned();
            let stderr = String::from_utf8_lossy(&result.decoded_stderr()?).into_owned();
            println!(
                "exec {:?} (exit={:?}, duration={}ms)\nstdout: {}\nstderr: {}",
                result.termination,
                result.exit_code,
                result.duration_ms,
                stdout.trim_end(),
                stderr.trim_end(),
            );
        }
        None => {
            println!("exec accepted (server negotiated protocol 1.6-1.8)");
        }
    }

    // 5. Renew the active lease when running longer workloads.
    let renewed = client
        .renew_lease(
            lease_id,
            &LeaseRenewRequest {
                version: ProtocolVersion::current(),
                sandbox_id: sandbox_id.to_owned(),
            },
        )
        .await?;
    println!("lease renewed until {}", renewed.expires_at_unix_ms);

    Ok(())
}

fn required_env(name: &str) -> Result<String, Box<dyn Error>> {
    env::var(name).map_err(|_| format!("missing required environment variable {name}").into())
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        })
}
