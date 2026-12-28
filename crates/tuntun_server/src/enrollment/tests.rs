use super::*;
use std::cell::RefCell;
use std::sync::Barrier;
use tuntun_auth::enrollment::request;
use tuntun_core::enrollment::HostKey;
use tuntun_core::testing::FixedClock;

struct Dir(PathBuf);
impl Dir {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("tuntun-admit-{}", rand::random::<u64>()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn public(n: u8) -> Ed25519PublicKey {
    Ed25519PublicKey(key(n).verifying_key().to_bytes())
}
fn proof(target: Target<'_>, grant: u8, device: u8, nonce: &Nonce) -> Enrollment {
    let host = format!(
        "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA{}",
        "A".repeat(1792)
    );
    request(
        &key(grant),
        &key(device),
        nonce,
        target.tenant,
        target.slot.clone(),
        HostKey::new(host).expect("fixture host key has the correct envelope"),
    )
}

#[tokio::test]
async fn the_ssh_key_and_binding_change_in_one_publication() -> Result<()> {
    let dir = Dir::new()?;
    let store = Files::Account(dir.0.clone());
    let tenant = TenantId::new("togepi")?;
    let slot = Slot::new("m15")?;
    let target = Target {
        tenant: &tenant,
        slot: &slot,
    };
    let clock = FixedClock::new(Timestamp::from_seconds(100));
    let expected = |seed| {
        let k = ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey(public(seed).0));
        format!(
            "restrict,command=\"/etc/tuntun-rack/bin/tuntun-server rack worker togepi\" {}\n",
            k.to_openssh().unwrap()
        )
    };
    let path = dir.0.join("authorized_keys");
    provision(&store, &clock, target, public(1))?;
    let pending = fs::read_to_string(&path)?;
    assert!(pending.ends_with(&expected(1)));
    assert_eq!(pending.lines().count(), 2);
    let nonce = Nonce([9; 32]);
    let try_device = |id| {
        admit(
            &store,
            &clock,
            target,
            &nonce,
            &proof(target, 1, id, &nonce),
        )
    };
    assert_eq!(try_device(2)?, Decision::Enrolled);
    let published = fs::read_to_string(&path)?;
    assert!(published.ends_with(&expected(2)));
    assert!(!published.contains(&expected(1)));
    assert_eq!(try_device(2)?, Decision::Confirmed);
    assert_eq!(try_device(3)?, Decision::Denied);
    assert!(provision(&store, &clock, target, public(3)).is_err());
    assert_eq!(fs::read_to_string(&path)?, published);
    assert_eq!(
        active(store.clone(), tenant.clone(), slot.clone())
            .await?
            .unwrap()
            .tunnel_key,
        public(2)
    );
    for bad in [
        published.replace(&expected(2), &expected(1)),
        format!("{published}{}", expected(3)),
        published.replace("restrict,", ""),
        published.replace("rack-v1", "rack-v2"),
    ] {
        fs::write(&path, &bad)?;
        assert!(load(&store, target).is_err());
        assert!(provision(&store, &clock, target, public(4)).is_err());
        assert_eq!(fs::read_to_string(&path)?, bad);
    }
    Ok(())
}

#[tokio::test]
async fn only_latest_grant_works_and_only_its_first_device_survives_restart() -> Result<()> {
    let dir = Dir::new()?;
    let db = Files::Shared(dir.0.clone());
    let tenant = TenantId::new("mew")?;
    let slot = Slot::new("m15")?;
    let target = Target {
        tenant: &tenant,
        slot: &slot,
    };
    let clock = FixedClock::new(Timestamp::from_seconds(100));
    let nonce = Nonce([1; 32]);
    let try_claim = |ticket, device| {
        admit(
            &db,
            &clock,
            target,
            &nonce,
            &proof(target, ticket, device, &nonce),
        )
    };
    assert_eq!(try_claim(1, 3)?, Decision::Denied);
    provision(&db, &clock, target, public(1))?;
    provision(&db, &clock, target, public(2))?;
    assert_eq!(try_claim(1, 3)?, Decision::Denied);
    clock.set(Timestamp::from_seconds(99));
    assert_eq!(try_claim(2, 3)?, Decision::Denied);
    clock.set(Timestamp::from_seconds(100) + LIFE);
    assert_eq!(try_claim(2, 3)?, Decision::Denied);
    assert!(
        active(Files::Shared(dir.0.clone()), tenant.clone(), slot.clone())
            .await?
            .is_none()
    );
    provision(&db, &clock, target, public(4))?;
    let wrong = Slot::new("m17")?;
    let other = Target {
        slot: &wrong,
        ..target
    };
    assert_eq!(
        admit(&db, &clock, target, &nonce, &proof(other, 4, 3, &nonce))?,
        Decision::Denied
    );
    assert_eq!(try_claim(4, 3)?, Decision::Enrolled);
    clock.advance_seconds(LIFE.seconds + 2);
    let fresh = Nonce([44; 32]);
    assert_eq!(
        admit(&db, &clock, target, &fresh, &proof(target, 4, 3, &fresh))?,
        Decision::Confirmed
    );
    assert_eq!(try_claim(4, 5)?, Decision::Denied);
    assert!(provision(&db, &clock, target, public(6)).is_err());
    let stored = active(Files::Shared(dir.0.clone()), tenant.clone(), slot)
        .await?
        .context("lost active node")?;
    assert_eq!(stored.tunnel_key, public(3));
    assert!(active(Files::Shared(dir.0.clone()), tenant, wrong)
        .await
        .is_err());
    Ok(())
}

#[test]
fn two_concurrent_devices_cannot_replace_each_other() -> Result<()> {
    let dir = Dir::new()?;
    let db = Files::Shared(dir.0.clone());
    let target = Target {
        tenant: &TenantId::new("mew")?,
        slot: &Slot::new("m15")?,
    };
    let clock = FixedClock::new(Timestamp::from_seconds(100));
    provision(&db, &clock, target, public(1))?;
    let nonce = Nonce([2; 32]);
    let barrier = Barrier::new(2);
    let claim = |device| {
        let envelope = proof(target, 1, device, &nonce);
        barrier.wait();
        admit(&db, &clock, target, &nonce, &envelope)
    };
    let outcomes = std::thread::scope(|s| {
        let a = s.spawn(|| claim(2));
        let b = s.spawn(|| claim(3));
        [
            a.join().expect("claim A ran"),
            b.join().expect("claim B ran"),
        ]
    });
    assert_eq!(
        outcomes
            .iter()
            .filter(|d| matches!(d, Ok(Decision::Enrolled)))
            .count(),
        1
    );
    for (result, device) in outcomes.into_iter().zip([2, 3]) {
        let winner = match result {
            Ok(Decision::Enrolled) => true,
            Err(err) => {
                assert!(err.to_string().contains("busy"));
                false
            }
            other => {
                assert!(matches!(other, Ok(Decision::Denied)));
                false
            }
        };
        let retry = admit(
            &db,
            &clock,
            target,
            &nonce,
            &proof(target, 1, device, &nonce),
        )?;
        assert_eq!(
            retry,
            if winner {
                Decision::Confirmed
            } else {
                Decision::Denied
            }
        );
    }
    Ok(())
}

#[test]
fn unreadable_or_future_state_never_reopens_a_slot() -> Result<()> {
    let dir = Dir::new()?;
    let path = dir.0.join("enrollment-mew.json");
    let target = Target {
        tenant: &TenantId::new("mew")?,
        slot: &Slot::new("m15")?,
    };
    let clock = FixedClock::new(Timestamp::from_seconds(100));
    for bytes in [b"{".to_vec(), br#"{"V2":{}}"#.to_vec(), vec![b' '; 8193]] {
        fs::write(&path, &bytes)?;
        assert!(provision(&Files::Shared(dir.0.clone()), &clock, target, public(1)).is_err());
        assert_eq!(fs::read(&path)?, bytes);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    None,
    Write,
    Sync,
}
struct Db<'a> {
    fault: Fault,
    disk: &'a RefCell<Option<RecordV1>>,
}
impl Storage for Db<'_> {
    fn transaction<T>(
        &self,
        _: Target<'_>,
        f: impl FnOnce(Option<RecordV1>) -> Result<(T, Change)>,
    ) -> Result<T> {
        let (result, change) = f(self.disk.borrow().clone())?;
        if !matches!(change, Change::NoWrite) {
            if let Change::Publish(record) = change {
                ensure!(self.fault != Fault::Write, "stage failed");
                self.disk.replace(Some(record));
            }
            ensure!(self.fault != Fault::Sync, "directory sync failed");
        }
        Ok(result)
    }
}

#[test]
fn lost_replies_have_one_authoritative_outcome_even_if_another_device_races() -> Result<()> {
    let target = Target {
        tenant: &TenantId::new("mew")?,
        slot: &Slot::new("m15")?,
    };
    let clock = FixedClock::new(Timestamp::from_seconds(100));
    // Explore each first-commit boundary, both retry orders and two identities.
    for fault in [Fault::None, Fault::Write, Fault::Sync] {
        for order in [[2, 3], [3, 2]] {
            let disk = RefCell::new(None);
            let ok = Db {
                fault: Fault::None,
                disk: &disk,
            };
            provision(&ok, &clock, target, public(1))?;
            let nonce = Nonce([1; 32]);
            let first = admit(
                &Db { fault, disk: &disk },
                &clock,
                target,
                &nonce,
                &proof(target, 1, 2, &nonce),
            );
            match fault {
                Fault::None => assert_eq!(first?, Decision::Enrolled),
                Fault::Write => assert!(first.is_err_and(|e| e.to_string() == "stage failed")),
                Fault::Sync => {
                    assert!(first.is_err_and(|e| e.to_string() == "directory sync failed"));
                }
            }
            let mut owner = (fault != Fault::Write).then_some(2);
            for device in order {
                let nonce = Nonce([device; 32]);
                let expected = match owner {
                    None => Decision::Enrolled,
                    Some(n) if n == device => Decision::Confirmed,
                    _ => Decision::Denied,
                };
                let verdict = admit(
                    &ok,
                    &clock,
                    target,
                    &nonce,
                    &proof(target, 1, device, &nonce),
                )?;
                assert_eq!(verdict, expected);
                owner.get_or_insert(device);
            }
        }
    }
    Ok(())
}

#[test]
fn ssh_command_has_no_general_execution_or_non_rack_selection() -> Result<()> {
    let mew = TenantId::new("mew")?;
    assert_eq!(Access::parse("pin mew")?, Access::Pin(mew.clone()));
    assert_eq!(Access::parse("connect mew")?, Access::Connect(mew.clone()));
    for bad in [
        "",
        "pin",
        "pin  mew",
        "pin mew\n",
        "connect ../mew",
        "connect mew more",
        "invite mew",
    ] {
        assert!(
            Access::parse(bad).is_err(),
            "unexpected SSH request accepted"
        );
    }
    use crate::config::TenantsFile;
    let legacy: TenantsFile = serde_json::from_str(r#"{"mew":{"authorizedKeys":["old"]}}"#)?;
    assert!(legacy.tenant(&mew)?.enrollment_slot.is_none());
    let mixed: TenantsFile =
        serde_json::from_str(r#"{"mew":{"authorizedKeys":["old"],"enrollmentSlot":"m15"}}"#)?;
    assert!(mixed.tenant(&mew).is_err());
    assert!(legacy.tenant(&TenantId::new("bidoof")?).is_err());
    Ok(())
}
