use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum_server::tls_rustls::RustlsConfig;
use officeadminstarter_server::{Inner, auth::Limiter, config::Config, crypto, guides::Guides, router, store::Store};

const HELP: &str = "officeadminstarter-server <config.toml>                  start the server
officeadminstarter-server <config.toml> reset-password   forget the password; restart the server to get a new setup code";

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,sqlx=warn".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (path, action) = match args.as_slice() {
        [p] if !p.starts_with('-') => (p, None),
        [p, a] if a == "reset-password" => (p, Some(a)),
        _ => {
            eprintln!("{HELP}");
            std::process::exit(2);
        }
    };
    let config = Config::load(path)?;
    std::fs::create_dir_all(&config.data_dir)?;
    let store = Store::open(&config.data_dir.join("officeadminstarter.db")).await?;
    if action.is_some() {
        store.clear_password().await?;
        println!("The password is removed. Restart the server, then read the new setup code from its log.");
        return Ok(());
    }

    // ring builds everywhere without extra tools. It is marked deprecated only because it has no
    // post-quantum key exchange, and Windows PowerShell 5.1 could not use that anyway.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider().install_default().map_err(|_| "TLS setup failed")?;
    let tls = crypto::load_or_create_cert(&config.data_dir, config.public_ip)?;
    let rustls_config = RustlsConfig::from_pem(tls.cert_pem, tls.key_pem).await?;

    let setup_code = match store.password_hash().await? {
        Some(_) => None,
        None => {
            let code = crypto::setup_code();
            println!("SETUP CODE: {code}");
            Some(code)
        }
    };
    println!("Address: {}", config.origin());
    println!("Certificate SHA-256: {}", tls.sha256);

    let listen = SocketAddr::from((Ipv4Addr::UNSPECIFIED, config.port));
    let app = Arc::new(Inner {
        store,
        config,
        guides: Guides::load(),
        cert_sha256: tls.sha256,
        limiter: Limiter::default(),
        setup_code: Mutex::new(setup_code),
        hash_slots: tokio::sync::Semaphore::new(2),
    });

    let cleaner = app.clone();
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(6 * 3600));
        loop {
            every.tick().await;
            if let Err(e) = cleaner.store.clean_up(cleaner.config.thresholds.keep_reports_days).await {
                tracing::error!("clean-up failed: {e}");
            }
        }
    });

    let handle = axum_server::Handle::new();
    let stopper = handle.clone();
    tokio::spawn(async move {
        wait_for_stop().await;
        stopper.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    axum_server::bind_rustls(listen, rustls_config)
        .handle(handle)
        .serve(router(app).into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

async fn wait_for_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
