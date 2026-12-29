// Control: iloader's own sign-in library, a throwaway identity and an address that cannot exist.
use isideload::anisette::remote_v3::RemoteV3AnisetteProvider;
use isideload::auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse};
use isideload::util::storage::InMemoryStorage;
use rootcause::prelude::Report;

#[tokio::main]
async fn main() {
    rustls::crypto::ring::default_provider().install_default().unwrap();
    tracing_subscriber::fmt().with_env_filter("isideload=debug").with_ansi(false).init();
    let pid = std::process::id();
    for server in ["mac-ani.jkcoxson.com", "ani.iloader.app", "new.ani.sidestore.io", "ani3.stikstore.app", "ani.sidestore.io"] {
        println!("PROBE iloader [{server}] begin");
        let provider = RemoteV3AnisetteProvider::new(&format!("https://{server}"), Box::new(InMemoryStorage::new()), "0".to_string()).unwrap();
        let result = AppleAccount::builder(&format!("probe-{pid}@example.invalid"))
            .anisette_provider(provider)
            .login("not-a-real-password", |_: TwoFactorCallbackParams| async { Ok::<_, Report>(TwoFactorCallbackResponse::Abort) })
            .await;
        match result {
            Ok(_) => println!("PROBE iloader [{server}] unexpected success"),
            Err(e) => println!("PROBE iloader [{server}] {}", format!("{e:?}").replace('\n', " | ")),
        }
    }
}
