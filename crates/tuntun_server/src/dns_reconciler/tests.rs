use super::*;
use serde_json::json;
use tuntun_core::testing::MockHttp;
use tuntun_dns::PorkbunCreds;

struct Fixture {
    sync: Reconciler<MockHttp>,
    dir: std::path::PathBuf,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("tuntun-dns-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir)?;
        let cfg = ServerConfig {
            domain: "lab.invalid".into(),
            public_ip: "192.0.2.35".into(),
            tenants_file: dir.join("tenants.json"),
            state_dir: dir.clone(),
            tunnel_listen: String::new(),
            auth_listen: String::new(),
            login_listen: String::new(),
            caddy_bin: dir.join("unused"),
            caddyfile_path: dir.join("unused"),
            caddy_admin: String::new(),
            caddy_log: dir.join("unused"),
            acme_email: String::new(),
            bastion_socket: dir.join("unused"),
        };
        std::fs::write(
            &cfg.tenants_file,
            br#"{
            "bidoof":{"enrollmentSlot":"m17"},
            "mew":{"enrollmentSlot":"m15"},
            "old":{"authorizedKeys":[]}
        }"#,
        )?;
        let sync = Reconciler::new(
            Arc::new(cfg),
            Arc::new(Registry::new()),
            Arc::new(PorkbunDns::new(
                MockHttp::new(),
                PorkbunCreds::from_strings("fixture", "fixture"),
            )),
        );
        Ok(Self { sync, dir })
    }

    fn http(&self) -> &MockHttp {
        self.sync.dns.http()
    }

    fn current(&self, label: &str) {
        self.http().push_json_response(
            200,
            &json!({
                "status": "SUCCESS", "records": [record(label)]
            }),
        );
    }
}

fn record(label: &str) -> serde_json::Value {
    json!({
        "id":"1", "name":format!("{label}.lab.invalid"), "type":"A",
        "content":"192.0.2.35", "ttl":"300"
    })
}

#[tokio::test]
async fn isolated_rack_only_creates_missing_exact_names() -> Result<()> {
    let f = Fixture::new()?;
    let policy = crate::rack::Policy::parse(br#"{"version":1,"address":"192.0.2.35","domain":"lab.invalid","hosts":[{"name":"togepi","slot":"m15"},{"name":"electabuzz","slot":"m17"}]}"#)?;
    f.current("ssh.togepi");
    f.http()
        .push_json_response(200, &json!({"status":"SUCCESS","records":[]}));
    f.http()
        .push_json_response(200, &json!({"status":"SUCCESS","id":3}));
    rack(&f.sync.dns, &policy).await?;
    let requests = f.http().requests();
    assert_eq!(requests.len(), 3);
    let body: serde_json::Value = serde_json::from_slice(&requests[2].body)?;
    assert_eq!(body["name"], "ssh.electabuzz");
    let mut conflict = record("ssh.togepi");
    conflict["content"] = json!("192.0.2.42");
    f.http()
        .push_json_response(200, &json!({"status":"SUCCESS","records":[conflict]}));
    f.http()
        .push_json_response(503, &json!({"message":"private"}));
    let err = rack(&f.sync.dns, &policy).await.unwrap_err().to_string();
    assert!(err.contains("conflicting DNS") && err.contains("503") && !err.contains("private"));
    assert_eq!(f.http().requests().len(), 5);
    Ok(())
}

#[tokio::test]
async fn create_only_missing_rack_names_before_the_first_connection() -> Result<()> {
    let f = Fixture::new()?;
    f.current("auth");
    for id in 2..=3 {
        f.http()
            .push_json_response(200, &json!({"status":"SUCCESS", "records":[]}));
        f.http()
            .push_json_response(200, &json!({"status":"SUCCESS","id":id}));
    }
    f.current("*.old");
    f.sync.reconcile_once().await?;
    let requests = f.http().requests();
    assert_eq!(requests.len(), 6);
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| r.url.as_str().ends_with("/dns/create/lab.invalid"))
        .collect();
    assert_eq!(writes.len(), 2);
    for (request, name) in writes.into_iter().zip(["*.bidoof", "*.mew"]) {
        let body: serde_json::Value = serde_json::from_slice(&request.body)?;
        assert_eq!(body["name"], name);
        assert_eq!(body["content"], "192.0.2.35");
        assert_eq!(body["type"], "A");
    }
    for label in ["auth", "*.bidoof", "*.mew", "*.old"] {
        f.current(label);
    }
    f.sync.reconcile_once().await?;
    assert_eq!(f.http().requests().len(), 10);
    Ok(())
}

#[tokio::test]
async fn failed_or_mismatched_lookups_cannot_turn_into_writes() -> Result<()> {
    let f = Fixture::new()?;
    f.current("auth");
    f.http()
        .push_json_response(503, &json!({"message":"unapproved-provider-text"}));
    f.current("*.wrong");
    f.http().push_json_response(
        200,
        &json!({
            "status":"SUCCESS","records":[record("*.old"),record("*.old")]
        }),
    );
    let err = f
        .sync
        .reconcile_once()
        .await
        .expect_err("incomplete DNS must fail");
    let problems = err
        .downcast_ref::<Incomplete>()
        .context("structured DNS failures")?;
    assert_eq!(problems.0.len(), 3);
    let message = err.to_string();
    assert!(message.contains("*.bidoof.lab.invalid") && message.contains("HTTP 503"));
    assert!(message.contains("*.mew.lab.invalid") && message.contains("ambiguous DNS lookup"));
    assert!(!message.contains("unapproved-provider-text"));
    let requests = f.http().requests();
    assert_eq!(requests.len(), 4);
    assert!(requests
        .iter()
        .all(|req| req.url.as_str().contains("retrieveByNameType")));
    Ok(())
}

#[tokio::test]
async fn unconfirmed_write_is_rechecked_and_never_repeated_blindly() -> Result<()> {
    let f = Fixture::new()?;
    f.current("auth");
    f.http()
        .push_json_response(200, &json!({"status":"SUCCESS","records":[]}));
    f.http()
        .push_error(tuntun_core::Error::port("http", "connection lost"));
    f.current("*.mew");
    f.current("*.old");
    let error = f
        .sync
        .reconcile_once()
        .await
        .expect_err("write confirmation missing");
    assert!(error.to_string().contains("creation unconfirmed"));
    for label in ["auth", "*.bidoof", "*.mew", "*.old"] {
        f.current(label);
    }
    f.sync.reconcile_once().await?;
    assert_eq!(f.http().requests().len(), 9);
    Ok(())
}
