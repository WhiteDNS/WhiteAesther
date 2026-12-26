//! Connection recipes shared by racing, reconnects and discovery,
//! enhanced with FilterNet pre-flight ISP hints and adaptive tactics.
use crate::core_supervisor::CoreProfile;
use crate::network_diag::NetworkPreFlightHint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineRecipe {
    pub protocol: String,
    pub masque_transport: String,
    pub fragment_client_hello: bool,
    pub hello_shape: String,
    pub fragment_size: String,
    pub fragment_delay: String,
    pub fragment_sni: bool,
    pub ech: Option<String>,
    pub ip_family: String,
    pub scan_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masque_sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub noize: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_grease: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech_resolver: Option<String>,
}

impl EngineRecipe {
    pub fn from_profile(p: &CoreProfile) -> Self {
        Self {
            protocol: p.protocol.clone(),
            masque_transport: p.masque_transport.clone(),
            fragment_client_hello: p.fragment_client_hello,
            hello_shape: p.hello_shape.clone(),
            fragment_size: p.fragment_size.clone(),
            fragment_delay: p.fragment_delay.clone(),
            fragment_sni: p.fragment_sni,
            ech: p.ech.clone(),
            ip_family: p.ip_family.clone(),
            scan_mode: p.scan_mode.clone(),
            masque_sni: p.tls.masque_sni.clone(),
            noize: None,
            disable_grease: None,
            ech_resolver: None,
        }
    }

    pub fn apply(&self, p: &CoreProfile) -> CoreProfile {
        let mut p = p.clone();
        p.protocol = self.protocol.clone();
        p.masque_transport = self.masque_transport.clone();
        p.fragment_client_hello = self.fragment_client_hello;
        p.hello_shape = self.hello_shape.clone();
        p.fragment_size = self.fragment_size.clone();
        p.fragment_delay = self.fragment_delay.clone();
        p.fragment_sni = self.fragment_sni;
        p.ech = self.ech.clone();
        p.ip_family = self.ip_family.clone();
        p.scan_mode = self.scan_mode.clone();
        if self.masque_sni.is_some() || !p.tls.masque_sni_pool.trim().is_empty() {
            p.tls.masque_sni = self.masque_sni.clone();
        }
        if let Some(noize) = &self.noize {
            p.noize = noize.clone();
        }
        if let Some(disable_grease) = self.disable_grease {
            p.disable_grease = disable_grease;
        }
        if let Some(resolver) = &self.ech_resolver {
            if p.ech_resolver.as_deref().is_none_or(|s| s.trim().is_empty()) {
                p.ech_resolver = Some(resolver.clone());
            }
        }
        p
    }

    pub fn label(&self) -> String {
        let transport = if self.protocol == "masque" {
            self.masque_transport.as_str()
        } else {
            &self.protocol
        };
        let mut label = format!("aether {transport}");
        if self.fragment_client_hello && self.masque_transport == "h2" {
            if self.hello_shape.is_empty() && self.fragment_size == "2-5" {
                label.push_str("+header-split");
            } else if self.hello_shape == "records"
                && self.noize.as_deref() == Some("aggressive")
                && self.disable_grease == Some(true)
            {
                label.push_str("+aggressive");
            } else if self.hello_shape.is_empty() {
                label.push_str("+fragment");
            } else {
                label.push('+');
                label.push_str(&self.hello_shape);
            }
        }
        if self
            .ech
            .as_deref()
            .is_some_and(|v| !v.is_empty() && !v.eq_ignore_ascii_case("off"))
        {
            label.push_str("+ech");
        }
        if self.ip_family == "v6" {
            label.push_str("+ipv6");
        } else if self.ip_family == "v4" {
            label.push_str("+ipv4");
        }
        if let Some(sni) = &self.masque_sni {
            label.push_str(&format!(" SNI {sni}"));
        }
        label
    }

    pub fn budget(&self) -> Duration {
        Duration::from_secs(match self.protocol.as_str() {
            "wom" => 45,
            "mim" => 90,
            "wg" | "gool" => 25,
            "masque" if self.scan_mode == "turbo" && self.fragment_client_hello && !self.hello_shape.is_empty() => 25,
            "masque" if self.scan_mode == "turbo" && self.fragment_size == "2-5" => 25,
            "masque" if self.scan_mode == "turbo" => 45,
            "masque" => 150,
            _ => 180,
        })
    }
}

/// Settings that invalidate a previously proven recipe. Credentials are hashed,
/// never persisted in route memory. Endpoint address is a hint, not policy.
pub fn context(p: &CoreProfile) -> String {
    let encoded = serde_json::json!({
        "protocol": p.protocol, "tls": p.tls, "groups": p.tls_groups,
        "ciphers": p.tls_ciphers, "grease": p.disable_grease, "ech": p.ech,
        "echDns": p.ech_resolver, "echDomain": p.ech_domain, "apiAddress": p.enroll_address,
        "upstream": p.upstream_proxy, "team": p.team, "ip": p.ip_family,
        "fragmentSize": p.fragment_size, "fragmentDelay": p.fragment_delay,
        "fragmentSni": p.fragment_sni, "fragment":p.fragment_client_hello, "shape": p.hello_shape, "noize": p.noize,
    }).to_string();
    format!("{:x}", Sha256::digest(encoded.as_bytes()))
}

/// Quick framings, record shaping, tactics, IPv6, WOM, deep H2 and MIM.
/// Explicit ECH-off and IPv4-only remain strict. The configured recipe gets
/// its own first attempt when it differs from the ordinary quick recipes.
fn push_unique(list: &mut Vec<EngineRecipe>, recipe: EngineRecipe) {
    if !list.contains(&recipe) {
        list.push(recipe);
    }
}

pub fn recipes(
    p: &CoreProfile,
    remembered: Option<&EngineRecipe>,
    failure: Option<&str>,
    pre_flight: Option<&NetworkPreFlightHint>,
) -> Vec<EngineRecipe> {
    let mut result = Vec::new();
    let handoff = p.tls.masque_handshake_via.as_deref().is_some_and(|value| !value.trim().is_empty());
    let mut base = p.clone();
    if handoff {
        base.masque_transport = "h3".into();
        base.ip_family = "v4".into();
    }
    base.endpoint_mode = "automatic".into();
    if !matches!(base.scan_mode.as_str(), "turbo" | "balanced") {
        base.scan_mode = "balanced".into();
    }
    if base.protocol != "masque"
        || base.fragment_client_hello
        || !base.hello_shape.is_empty()
        || base.ech_setting().is_some()
    {
        let mut configured = base.clone();
        configured.scan_mode = "turbo".into();
        push_unique(&mut result, EngineRecipe::from_profile(&configured));
    }
    let mut h2 = base.clone();
    h2.protocol = "masque".into();
    h2.masque_transport = "h2".into();
    h2.scan_mode = "turbo".into();
    h2.fragment_client_hello = false;
    h2.hello_shape.clear();
    let mut h3 = h2.clone();
    h3.masque_transport = "h3".into();
    let names = if p.auto_route && p.tls.masque_sni.as_deref().is_none_or(|s| s.trim().is_empty()) {
        p.tls.sni_candidates().unwrap_or_default()
    } else {
        Vec::new()
    };
    let custom_h2 = |name: &String| {
        let mut candidate = h2.clone();
        candidate.fragment_client_hello = p.fragment_client_hello;
        candidate.hello_shape = p.hello_shape.clone();
        candidate.tls.masque_sni = Some(name.clone());
        candidate
    };
    let custom_h3 = |name: &String| {
        let mut candidate = h3.clone();
        candidate.tls.masque_sni = Some(name.clone());
        candidate
    };
    let prefer_h3 = remembered.is_some_and(|r| r.masque_transport == "h3");
    if prefer_h3 {
        push_unique(&mut result, EngineRecipe::from_profile(&h3));
        push_unique(&mut result, EngineRecipe::from_profile(&h2));
    } else {
        push_unique(&mut result, EngineRecipe::from_profile(&h2));
        for name in names.iter().take(2) {
            push_unique(&mut result, EngineRecipe::from_profile(&custom_h2(name)));
        }
        push_unique(&mut result, EngineRecipe::from_profile(&h3));
    }
    for name in &names {
        if prefer_h3 {
            push_unique(&mut result, EngineRecipe::from_profile(&custom_h3(name)));
            push_unique(&mut result, EngineRecipe::from_profile(&custom_h2(name)));
        } else {
            push_unique(&mut result, EngineRecipe::from_profile(&custom_h2(name)));
            push_unique(&mut result, EngineRecipe::from_profile(&custom_h3(name)));
        }
    }
    let mut records = h2.clone();
    records.fragment_client_hello = true;
    records.hello_shape = "records".into();
    push_unique(&mut result, EngineRecipe::from_profile(&records));
    // Desktop aether 2.5.0 supports hello_shape ""|"records"|"compact", so anti-frag-trap
    // header splitting is expressed via tight 2-5 byte writes with 10-14ms delay.
    let mut header_split = h2.clone();
    header_split.fragment_client_hello = true;
    header_split.hello_shape.clear();
    header_split.fragment_size = "2-5".into();
    header_split.fragment_delay = "10-14".into();
    header_split.fragment_sni = true;
    push_unique(&mut result, EngineRecipe::from_profile(&header_split));
    if names.is_empty() && p.tls.masque_sni.as_deref().is_none_or(|s| s.trim().is_empty()) {
        let mut clean_sni = header_split.clone();
        clean_sni.tls.masque_sni = Some("speed.cloudflare.com".into());
        push_unique(&mut result, EngineRecipe::from_profile(&clean_sni));
    }
    let mut aggressive = EngineRecipe::from_profile(&records);
    aggressive.noize = Some("aggressive".into());
    aggressive.disable_grease = Some(true);
    push_unique(&mut result, aggressive);
    let mut fragmented = h2.clone();
    fragmented.fragment_client_hello = true;
    push_unique(&mut result, EngineRecipe::from_profile(&fragmented));
    if !p
        .ech
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("off"))
    {
        let fallback_ech_dns = if p.ech_resolver.as_deref().is_none_or(|s| s.trim().is_empty()) {
            pre_flight
                .and_then(|h| (!h.best_ech_dns.trim().is_empty()).then(|| h.best_ech_dns.clone()))
                .or_else(|| {
                    pre_flight
                        .filter(|h| h.dns_poisoned || h.quic_blocked)
                        .map(|_| "https://1.1.1.1/dns-query".into())
                })
        } else {
            None
        };
        let mut encrypted_h2 = h2.clone();
        encrypted_h2.ech = Some(p.ech_setting().unwrap_or("auto").into());
        let mut r2 = EngineRecipe::from_profile(&encrypted_h2);
        r2.ech_resolver = fallback_ech_dns.clone();
        push_unique(&mut result, r2);
        let mut encrypted_h3 = encrypted_h2;
        encrypted_h3.masque_transport = "h3".into();
        let mut r3 = EngineRecipe::from_profile(&encrypted_h3);
        r3.ech_resolver = fallback_ech_dns;
        push_unique(&mut result, r3);
    }
    let mut compact = h2.clone();
    compact.fragment_client_hello = true;
    compact.hello_shape = "compact".into();
    push_unique(&mut result, EngineRecipe::from_profile(&compact));
    if p.ip_family == "both" {
        let mut ipv4 = header_split;
        ipv4.ip_family = "v4".into();
        push_unique(&mut result, EngineRecipe::from_profile(&ipv4));
    }
    if p.ip_family != "v4" {
        let mut ipv6 = h2.clone();
        ipv6.ip_family = "v6".into();
        push_unique(&mut result, EngineRecipe::from_profile(&ipv6));
    }
    if !handoff {
        let mut wg = EngineRecipe::from_profile(&h2);
        wg.protocol = "wg".into();
        wg.noize = Some("aggressive".into());
        push_unique(&mut result, wg);
        let mut gool = EngineRecipe::from_profile(&h2);
        gool.protocol = "gool".into();
        gool.noize = Some("aggressive".into());
        push_unique(&mut result, gool);
    }
    let mut wom = h2.clone();
    wom.protocol = "wom".into();
    push_unique(&mut result, EngineRecipe::from_profile(&wom));
    let mut full = h2.clone();
    full.scan_mode = "balanced".into();
    push_unique(&mut result, EngineRecipe::from_profile(&full));
    let mut mim = h2.clone();
    mim.protocol = "mim".into();
    push_unique(&mut result, EngineRecipe::from_profile(&mim));
    if names.is_empty() && p.auto_route && p.tls.masque_sni.as_deref().is_none_or(|s| s.trim().is_empty()) {
        for name in ["cdnjs.cloudflare.com", "imagedelivery.net", "static.cloudflareinsights.com",
                     "developers.cloudflare.com", "blog.cloudflare.com", "speed.cloudflare.com", "dash.cloudflare.com"] {
            let mut candidate = if handoff { h3.clone() } else { h2.clone() };
            candidate.tls.masque_sni = Some(name.into());
            push_unique(&mut result, EngineRecipe::from_profile(&candidate));
        }
    }
    if handoff {
        result.retain(|r| r.masque_transport == "h3" && r.ip_family == "v4" &&
            matches!(r.protocol.as_str(), "masque" | "mim" | "wom"));
    }
    if let Some(hint) = pre_flight {
        reorder_for_preflight(&mut result, hint, prefer_h3);
    }
    if let Some(recipe) = remembered {
        if result.contains(recipe) {
            result.retain(|r| r != recipe);
            result.insert(0, recipe.clone());
        }
    }
    if let Some(failure) = failure {
        let lower = failure.to_ascii_lowercase();
        let wanted = if lower.contains("ech") {
            result
                .iter()
                .position(|r| r.ech.as_deref().is_some_and(|v| v != "off"))
        } else if lower.contains("unrecognised name") || lower.contains("unrecognized name") {
            result.iter().position(|r| r.fragment_client_hello)
        } else {
            None
        };
        if let Some(index) = wanted {
            let recipe = result.remove(index);
            result.insert(0, recipe);
        }
    }
    result
}

/// Reorders `recipes` based on a FilterNet pre-flight ISP fingerprint without
/// ever dropping a recipe. Real connection evidence runs afterwards and wins.
pub fn reorder_for_preflight(
    recipes: &mut Vec<EngineRecipe>,
    hint: &NetworkPreFlightHint,
    remembered_is_h3: bool,
) {
    let has_evasion = |names: &[&str]| hint.working_evasions.iter().any(|e| names.contains(&e.as_str()));
    let is_header_split = |r: &EngineRecipe| {
        r.protocol == "masque" && r.masque_transport == "h2" && r.fragment_client_hello
            && r.hello_shape.is_empty() && r.fragment_size == "2-5"
    };
    let is_records = |r: &EngineRecipe| {
        r.protocol == "masque" && r.masque_transport == "h2" && r.fragment_client_hello
            && r.hello_shape == "records" && r.noize.is_none()
    };
    let is_udp = |r: &EngineRecipe| {
        (r.protocol == "masque" && r.masque_transport == "h3") || matches!(r.protocol.as_str(), "wg" | "gool")
    };
    let is_h2_tactic = |r: &EngineRecipe| r.protocol == "masque" && r.masque_transport == "h2" && r.scan_mode == "turbo";

    if hint.anti_frag_trap && has_evasion(&["rec_hdr_split", "split_5b"]) {
        let mut promoted = Vec::new();
        let mut rest = Vec::new();
        for r in recipes.drain(..) {
            if is_header_split(&r) {
                promoted.push(r);
            } else {
                rest.push(r);
            }
        }
        promoted.extend(rest);
        *recipes = promoted;
    } else if hint.sni_reset_confirmed && has_evasion(&["rec_split_2", "rec_split_5"]) {
        let mut promoted = Vec::new();
        let mut rest = Vec::new();
        for r in recipes.drain(..) {
            if (is_header_split(&r) && r.masque_sni.is_some()) || is_records(&r) {
                promoted.push(r);
            } else {
                rest.push(r);
            }
        }
        let insert_at = rest
            .iter()
            .position(|r| r.protocol == "masque" && r.masque_transport == "h2" && !r.fragment_client_hello)
            .unwrap_or(0);
        let tail = rest.split_off(insert_at);
        rest.extend(promoted);
        rest.extend(tail);
        *recipes = rest;
    }

    if hint.quic_blocked && !remembered_is_h3 {
        let mut udp = Vec::new();
        let mut non_udp = Vec::new();
        for r in recipes.drain(..) {
            if is_udp(&r) {
                udp.push(r);
            } else {
                non_udp.push(r);
            }
        }
        if let Some(last_h2) = non_udp.iter().rposition(is_h2_tactic) {
            let tail = non_udp.split_off(last_h2 + 1);
            non_udp.extend(udp);
            non_udp.extend(tail);
            *recipes = non_udp;
        } else {
            non_udp.extend(udp);
            *recipes = non_udp;
        }
    } else if !hint.quic_blocked && hint.sni_reset_confirmed && !remembered_is_h3 {
        let mut fast_udp = Vec::new();
        let mut rest = Vec::new();
        for r in recipes.drain(..) {
            let is_fast_h3 = r.protocol == "masque" && r.masque_transport == "h3" && r.ech.is_none() && r.masque_sni.is_none();
            let is_wg = r.protocol == "wg";
            if is_fast_h3 || is_wg {
                fast_udp.push(r);
            } else {
                rest.push(r);
            }
        }
        let insert_at = rest
            .iter()
            .position(|r| r.label() == "aether h2+aggressive")
            .unwrap_or(rest.len());
        let tail = rest.split_off(insert_at);
        rest.extend(fast_udp);
        rest.extend(tail);
        *recipes = rest;
    }
}

#[test]
fn a_handshake_helper_keeps_automatic_recipes_on_ipv4_http3() {
    let mut profile = CoreProfile::default();
    profile.tls.masque_handshake_via = Some("socks5://127.0.0.1:1080".into());
    let candidates = recipes(&profile, None, None, None);
    assert!(!candidates.is_empty());
    assert!(candidates.iter().all(|recipe| recipe.masque_transport == "h3" && recipe.ip_family == "v4"));
    assert!(candidates.iter().any(|recipe| recipe.masque_sni.as_deref() == Some("cdnjs.cloudflare.com")));
}

pub fn conclusive_identity_error(reason: &str) -> bool {
    let reason = reason.to_ascii_lowercase();
    [
        "registration on hold",
        "registration is on hold",
        "rate limited",
        "rate-limited",
        "429",
        "identity refused",
        "identity has been refused",
        "registration budget",
        "retry-after",
    ]
    .iter()
    .any(|needle| reason.contains(needle))
}

/// Android's one-minute floor, doubling for consecutive fast failures, capped
/// at eight minutes. Successful or full-duration rounds do not sleep again.
pub fn pause_after_round(elapsed: Duration, fast_rounds: u32) -> Duration {
    if fast_rounds == 0 {
        return Duration::ZERO;
    }
    Duration::from_secs(60u64 << fast_rounds.saturating_sub(1).min(3)).saturating_sub(elapsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn custom_sni_names_are_tried_for_both_framings_and_the_winner_is_reused() {
        let mut p = CoreProfile { auto_route: true, ..CoreProfile::default() };
        let names = (1..=64).map(|i| format!("sni{i}.example")).collect::<Vec<_>>();
        p.tls.masque_sni_pool = format!("{}, SNI1.example.، sni2.example", names.join("\n"));
        assert_eq!(p.tls.sni_candidates().unwrap(), names);
        let all = recipes(&p, None, None, None);
        let custom = all.iter().filter(|r| r.masque_sni.is_some()).collect::<Vec<_>>();
        assert_eq!(custom.len(), 128);
        for transport in ["h2", "h3"] {
            assert_eq!(custom.iter().filter(|r| r.masque_transport == transport).count(), 64);
        }
        let winner = *custom.last().unwrap();
        assert_eq!(winner.apply(&p).tls.masque_sni.as_deref(), Some("sni64.example"));
        assert_eq!(recipes(&p, Some(winner), None, None).first(), Some(winner));
        assert!(EngineRecipe::from_profile(&p).apply(&winner.apply(&p)).tls.masque_sni.is_none());
        p.tls.masque_sni = Some("manual.example".into());
        assert!(recipes(&p, None, None, None).iter().all(|r| r.masque_sni.as_deref() == Some("manual.example")));
        for invalid in ["https://example.org", "example.org:443", "192.0.2.1", "example.org.."] {
            p.tls.masque_sni_pool = invalid.into();
            assert!(p.tls.validate().is_err(), "{invalid}");
        }
        p.tls.masque_sni_pool = names.join("\n") + "\nextra.example";
        assert!(p.tls.validate().is_err());
    }
    #[test]
    fn every_android_recovery_tactic_is_reachable_and_bounded() {
        let p = CoreProfile::default();
        let all = recipes(&p, None, None, None);
        for name in [
            "aether h2",
            "aether h3",
            "aether h2+records",
            "aether h2+header-split",
            "aether h2+aggressive",
            "aether h2+compact",
            "aether h2+fragment",
            "aether h2+ech",
            "aether h3+ech",
            "aether h2+header-split+ipv4",
            "aether h2+ipv6",
            "aether wg",
            "aether gool",
            "aether wom",
            "aether mim",
        ] {
            assert!(all.iter().any(|r| r.label() == name), "{name} missing from {:?}", all.iter().map(EngineRecipe::label).collect::<Vec<_>>());
        }
        assert!(all.iter().any(|r| r.scan_mode == "balanced"));
        assert!(all.iter().all(|r| r.budget() <= Duration::from_secs(300)));
    }
    #[test]
    fn preflight_hints_reorder_without_dropping_and_inject_ech_dns() {
        let p = CoreProfile::default();
        let base_count = recipes(&p, None, None, None).len();
        let trap_hint = NetworkPreFlightHint {
            quic_blocked: true,
            anti_frag_trap: true,
            working_evasions: vec!["rec_hdr_split".into()],
            best_ech_dns: "https://9.9.9.9/dns-query".into(),
            ..Default::default()
        };
        let ordered = recipes(&p, None, None, Some(&trap_hint));
        assert_eq!(ordered.len(), base_count);
        assert!(ordered[0].label().starts_with("aether h2+header-split"));
        let first_h3 = ordered.iter().position(|r| r.protocol == "masque" && r.masque_transport == "h3").unwrap();
        let last_h2 = ordered.iter().rposition(|r| r.protocol == "masque" && r.masque_transport == "h2" && r.scan_mode == "turbo").unwrap();
        assert!(first_h3 > last_h2);
        let ech = ordered.iter().find(|r| r.label() == "aether h2+ech").unwrap();
        assert_eq!(ech.ech_resolver.as_deref(), Some("https://9.9.9.9/dns-query"));

        let udp_hint = NetworkPreFlightHint {
            quic_blocked: false,
            sni_reset_confirmed: true,
            ..Default::default()
        };
        let udp_ordered = recipes(&p, None, None, Some(&udp_hint));
        let heavy_idx = udp_ordered.iter().position(|r| r.label() == "aether h2+aggressive").unwrap();
        assert!(udp_ordered.iter().position(|r| r.label() == "aether h3").unwrap() < heavy_idx);
        assert!(udp_ordered.iter().position(|r| r.label() == "aether wg").unwrap() < heavy_idx);
    }
    #[test]
    fn only_this_networks_proven_framing_moves_h3_ahead() {
        let quick = |all: &[EngineRecipe]| -> Vec<String> {
            all.iter().filter(|r| r.label() == "aether h2" || r.label() == "aether h3").take(2).map(EngineRecipe::label).collect()
        };
        // An H3 profile won elsewhere is not evidence here: H2 first.
        let mut p = CoreProfile::default();
        p.masque_transport = "h3".into();
        assert_eq!(quick(&recipes(&p, None, None, None)), ["aether h2", "aether h3"]);
        // H3 proven on this network: H3 first.
        let proven = recipes(&p, None, None, None).into_iter().find(|r| r.label() == "aether h3").unwrap();
        assert_eq!(quick(&recipes(&CoreProfile::default(), Some(&proven), None, None)), ["aether h3", "aether h2"]);
    }
    #[test]
    fn ipv4_and_ech_off_are_not_overridden() {
        let p = CoreProfile {
            ip_family: "v4".into(),
            ech: Some("off".into()),
            ..Default::default()
        };
        assert!(recipes(&p, None, None, None)
            .iter()
            .all(|r| r.ip_family == "v4" && r.ech.as_deref() == Some("off")));
    }
    #[test]
    fn only_one_method_working_still_produces_its_exact_recipe() {
        let p = CoreProfile::default();
        for working in [
            "aether h2+records",
            "aether h2+compact",
            "aether h3+ech",
            "aether h2+ipv6",
            "aether wom",
        ] {
            let selected = recipes(&p, None, None, None)
                .into_iter()
                .find(|r| r.label() == working)
                .unwrap();
            assert_eq!(EngineRecipe::from_profile(&selected.apply(&p)), selected);
            assert_eq!(recipes(&p, Some(&selected), None, None)[0], selected);
        }
    }
    #[test]
    fn changed_tls_and_upstream_invalidate_proofs_without_storing_secrets() {
        let p = CoreProfile::default();
        let mut q = p.clone();
        q.tls.masque_sni = Some("example.com".into());
        assert_ne!(context(&p), context(&q));
        q = p.clone();
        q.upstream_proxy = "socks5://user:secret@127.0.0.1:1234".into();
        assert_ne!(context(&p), context(&q));
        assert!(!context(&q).contains("secret"));
    }
    #[test]
    fn fast_round_backoff_matches_android() {
        assert_eq!(
            pause_after_round(Duration::from_secs(10), 1),
            Duration::from_secs(50)
        );
        assert_eq!(
            pause_after_round(Duration::from_secs(10), 9),
            Duration::from_secs(470)
        );
        assert_eq!(
            pause_after_round(Duration::from_secs(80), 1),
            Duration::ZERO
        );
    }
}
