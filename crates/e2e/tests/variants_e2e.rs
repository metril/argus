//! Per-browser list variants through the real proxy: the browser the request names (its
//! `User-Agent` and client hints) decides which `!#if env_*` branches of the lists apply.

use e2e::{e2e_test, MockResponse, TestEnv};
use filter_engine::{build_set, ListFormat, ListInput};

const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";
const CHROME_ANDROID: &str = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Mobile Safari/537.36";

async fn blocked_as(env: &TestEnv, ua: &str, host: &str) -> bool {
    env.origin.route("/a.js", MockResponse::ok("origin-body"));
    let r = env
        .client()
        .request(reqwest::Method::GET, &env.origin.https_url(host, "/a.js"))
        .header("user-agent", ua)
        .header("sec-fetch-dest", "script")
        .header("referer", "https://page.test/")
        .send()
        .await;
    e2e::was_blocked(&r)
}

e2e_test!(
    variant_rules_follow_the_browser_that_asks,
    rules = Vec::<&str>::new(),
    |env| {
        build_set(&[ListInput {
            id: "l".into(),
            content: "||all.test^\n\
                !#if env_firefox\n||ff.test^\n!#endif\n\
                !#if env_mobile\n||mobile.test^\n!#endif\n\
                !#if env_chromium && !env_mobile\n||desktop-chromium.test^\n!#endif\n"
                .into(),
            format: ListFormat::Ubo,
            ..Default::default()
        }])
        .install_into(&env.proxy.engine);
        // Every browser: the rules written for all of them.
        for ua in [FIREFOX, CHROME, CHROME_ANDROID] {
            assert!(blocked_as(&env, ua, "all.test").await, "{ua}");
        }
        assert!(blocked_as(&env, FIREFOX, "ff.test").await);
        assert!(!blocked_as(&env, CHROME, "ff.test").await);
        assert!(blocked_as(&env, CHROME_ANDROID, "mobile.test").await);
        assert!(!blocked_as(&env, CHROME, "mobile.test").await);
        assert!(blocked_as(&env, CHROME, "desktop-chromium.test").await);
        assert!(!blocked_as(&env, CHROME_ANDROID, "desktop-chromium.test").await);
        assert!(!blocked_as(&env, FIREFOX, "desktop-chromium.test").await);
    }
);
