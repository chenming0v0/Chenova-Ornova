// SPDX-License-Identifier: AGPL-3.0-only
use ornova::{Grant, Identity, Invitation};
#[test]
fn grant_roundtrip_and_mixed_grants_rejected() {
    let identity = Identity::generate().unwrap();
    for grant in [Grant::DiagnosticEcho, Grant::MediaSession] {
        let invite =
            Invitation::create_with_grant(&identity, "127.0.0.1:39000".parse().unwrap(), 60, grant)
                .unwrap();
        assert_eq!(
            Invitation::from_uri(&invite.to_uri().unwrap())
                .unwrap()
                .grant(),
            grant
        );
        let mut json: serde_json::Value = serde_json::from_str(&invite.to_json().unwrap()).unwrap();
        for features in [
            serde_json::json!([]),
            serde_json::json!(["diagnostic_echo", "media_session"]),
            serde_json::json!(["media_session", "media_session"]),
            serde_json::json!(["unknown"]),
        ] {
            json["granted_features"] = features;
            assert!(Invitation::from_json(&json.to_string()).is_err());
        }
    }
}
