//! AI-assisted contextual risk (spec patch_core 4.1, option A), through any OpenAI-compatible chat API (Ollama,
//! vLLM, LocalAI, OpenAI…).
//!
//! The model only ever *advises* one value: the contextual risk of a patch batch, with its reasons. The stability
//! risk, the decision table, waivers, windows and every safety net stay deterministic. Any problem (provider down,
//! timeout, malformed or out-of-range answer) falls back to the deterministic engine and says so in the rationale.
use crate::engine::policy::PolicyDef;
use crate::engine::risk::{self, AssessInput, Assessment};
use anyhow::{anyhow, bail, Context, Result};
use croustypatch_common::model::RiskLevel;
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct AiConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: Zeroizing<String>,
    pub timeout_secs: u64,
}

/// What an AI call is for; each use-case is mapped to a profile in the `ai` setting (`use`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UseCase {
    /// Contextual-risk validation (planner, scheduler, task review): small and cheap models are enough.
    ContextValidation,
    /// Docker upgrade migration plan (and future Docker suggestions): wants a stronger model.
    DockerUpgrade,
    /// Advice on one container's configuration (facts only, never env values): same tier as the upgrade plan.
    DockerAdvice,
}

impl UseCase {
    pub const ALL: [UseCase; 3] = [UseCase::ContextValidation, UseCase::DockerUpgrade, UseCase::DockerAdvice];
    pub fn key(self) -> &'static str {
        match self {
            UseCase::ContextValidation => "context_validation",
            UseCase::DockerUpgrade => "docker_upgrade",
            UseCase::DockerAdvice => "docker_advice",
        }
    }
    fn tier(self) -> &'static str {
        match self {
            UseCase::ContextValidation => "simple",
            UseCase::DockerUpgrade | UseCase::DockerAdvice => "complex",
        }
    }
}

pub const TIERS: [&str; 2] = ["simple", "complex"];

/// Bring any stored/submitted `ai` setting to the current shape `{ profiles: [...], use: {...} }`.
/// The legacy shape (one flat config: enabled, base_url, model, api_key, timeout_secs) becomes a single profile
/// used for both use-cases. Missing ids are generated. Secrets are left untouched (still in clear in memory).
pub fn normalize_setting(v: &Value) -> Value {
    let str_of = |o: &Value, k: &str| o.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    if !v.get("profiles").is_some_and(|p| p.is_array()) {
        let has_legacy = ["base_url", "model", "api_key"].iter().any(|k| !str_of(v, k).is_empty());
        if !has_legacy {
            return json!({ "profiles": [], "use": {} });
        }
        let mut p = json!({
            "id": "default", "name": "Default", "tier": "simple",
            "base_url": str_of(v, "base_url"), "model": str_of(v, "model"), "api_key": v.get("api_key").and_then(|x| x.as_str()).unwrap_or(""),
            "enabled": v.get("enabled").and_then(|x| x.as_bool()) == Some(true),
        });
        if let Some(t) = v.get("timeout_secs").and_then(|x| x.as_u64()) {
            p["timeout_secs"] = json!(t);
        }
        return json!({ "profiles": [p], "use": { "context_validation": "default", "docker_upgrade": "default", "docker_advice": "default" } });
    }
    let profiles: Vec<Value> = v["profiles"]
        .as_array()
        .map(|a| a.iter().filter(|p| p.is_object()).cloned().collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .map(|mut p| {
            if str_of(&p, "id").is_empty() {
                p["id"] = json!(uuid::Uuid::new_v4().to_string());
            }
            if !TIERS.contains(&str_of(&p, "tier").as_str()) {
                p["tier"] = json!("simple");
            }
            p
        })
        .collect();
    let mut uses = serde_json::Map::new();
    for u in UseCase::ALL {
        let id = v.get("use").map(|m| str_of(m, u.key())).unwrap_or_default();
        if !id.is_empty() {
            uses.insert(u.key().into(), json!(id));
        }
    }
    json!({ "profiles": profiles, "use": uses })
}

impl AiConfig {
    fn from_profile(p: &Value) -> Option<Self> {
        let s = |k: &str| p.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        if p.get("enabled").and_then(|x| x.as_bool()) != Some(true) || s("base_url").is_empty() || s("model").is_empty() {
            return None;
        }
        Some(Self { base_url: s("base_url"), model: s("model"), api_key: Zeroizing::new(s("api_key")), timeout_secs: p.get("timeout_secs").and_then(|x| x.as_u64()).unwrap_or(90).clamp(5, 600) })
    }

    /// The profile (a JSON object of the normalized setting) serving a use-case, with the fallbacks:
    /// the mapped profile if it exists (usable only if enabled and complete: a mapped profile that is switched off
    /// means AI is off for that use); otherwise the first usable profile of the matching tier, then any usable one.
    pub fn resolve_profile(setting: &Value, uc: UseCase) -> Option<Value> {
        let n = normalize_setting(setting);
        let profiles = n["profiles"].as_array()?;
        let usable = |p: &&Value| Self::from_profile(p).is_some();
        if let Some(id) = n["use"].get(uc.key()).and_then(|x| x.as_str()) {
            if let Some(p) = profiles.iter().find(|p| p["id"].as_str() == Some(id)) {
                return Self::from_profile(p).map(|_| p.clone());
            }
        }
        profiles.iter().filter(usable).find(|p| p["tier"].as_str() == Some(uc.tier())).or_else(|| profiles.iter().find(usable)).cloned()
    }

    /// The provider for a use-case from the `ai` setting; None when AI is off or nothing is configured.
    pub fn for_use(setting: &Value, uc: UseCase) -> Option<Self> {
        Self::resolve_profile(setting, uc).and_then(|p| Self::from_profile(&p))
    }

    /// A given profile by id (tests from the settings page); None if unknown, switched off or incomplete.
    pub fn for_profile(setting: &Value, id: &str) -> Option<Self> {
        let n = normalize_setting(setting);
        n["profiles"].as_array()?.iter().find(|p| p["id"].as_str() == Some(id)).and_then(Self::from_profile)
    }
}

/// What the model is asked to return.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub contextual_risk: RiskLevel,
    pub rationale: Vec<String>,
    pub confidence: f64,
}

pub const SYSTEM_PROMPT: &str = "You are the risk analyst of a patch management system. You receive one batch of pending \
package updates for one machine, with what is known about the machine and the vulnerabilities fixed. Judge the \
CONTEXTUAL risk of leaving the machine unpatched: how likely and how harmful exploitation is on THIS machine \
(exposure, environment, criticality, exploitation in the wild, CVSS). Do not judge the risk of the update itself. \
Answer with ONE JSON object and nothing else: {\"contextual_risk\": \"Low\"|\"Medium\"|\"High\"|\"Critical\", \
\"rationale\": [up to 4 short sentences], \"confidence\": number between 0 and 1}. The deterministic baseline is \
given; depart from it only for a concrete reason you state.";

/// Facts given to the model. No secrets: host attributes, package names and versions, CVE metadata.
pub fn context(input: &AssessInput, packages: &[Value], baseline: &Assessment) -> Value {
    json!({
        "machine": {
            "os": format!("{} ({})", input.distro, input.os_family),
            "type": input.asset_type,
            "environment": input.asset_environment,
            "criticality": input.criticality,
            "exposed_to_internet": input.internet_exposed,
            "has_staging_copy": input.has_staging,
            "tags": input.tags,
        },
        "updates": {
            "count": input.package_count,
            "security_count": input.security_count,
            "highest_cvss": input.max_cvss,
            "exploited_in_the_wild": input.any_exploited,
            "packages": packages,
        },
        "deterministic_baseline": {
            "contextual_risk": baseline.contextual_risk,
            "matched_rule": baseline.matched_rule,
        }
    })
}

#[derive(Deserialize)]
struct Raw {
    contextual_risk: String,
    #[serde(default)]
    rationale: Value,
    #[serde(default)]
    confidence: Option<f64>,
}

/// Parse and validate the model's answer. Tolerates a ```json fence or text around the object; nothing else.
pub fn parse_verdict(text: &str) -> Result<Verdict> {
    let start = text.find('{').ok_or_else(|| anyhow!("no JSON object in the answer"))?;
    let end = text.rfind('}').ok_or_else(|| anyhow!("no JSON object in the answer"))?;
    let raw: Raw = serde_json::from_str(&text[start..=end]).context("answer is not the expected JSON")?;
    let risk = match raw.contextual_risk.trim().to_ascii_lowercase().as_str() {
        "low" => RiskLevel::Low,
        "medium" => RiskLevel::Medium,
        "high" => RiskLevel::High,
        "critical" => RiskLevel::Critical,
        other => bail!("contextual_risk {other:?} is not Low, Medium, High or Critical"),
    };
    let rationale: Vec<String> = match raw.rationale {
        Value::Array(a) => a.into_iter().filter_map(|v| v.as_str().map(clean)).filter(|s| !s.is_empty()).take(4).collect(),
        Value::String(s) => vec![clean(&s)],
        _ => vec![],
    };
    let confidence = raw.confidence.filter(|c| c.is_finite()).unwrap_or(0.5).clamp(0.0, 1.0);
    Ok(Verdict { contextual_risk: risk, rationale, confidence })
}

/// Model text goes into the UI and the audit trail: single line, bounded, no control characters.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ").chars().take(300).collect()
}

/// One chat completion; returns the assistant's text.
pub async fn complete(cfg: &AiConfig, system: &str, user: &str) -> Result<String> {
    let url = format!("{}/chat/completions", cfg.base_url.trim_end_matches('/'));
    let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(cfg.timeout_secs)).build()?;
    let mut req = http.post(&url).json(&json!({
        "model": cfg.model,
        "temperature": 0,
        "response_format": { "type": "json_object" },
        "messages": [ { "role": "system", "content": system }, { "role": "user", "content": user } ],
    }));
    if !cfg.api_key.is_empty() {
        req = req.bearer_auth(cfg.api_key.as_str());
    }
    let r = req.send().await.with_context(|| format!("contacting {url}"))?;
    let status = r.status();
    let body: Value = r.json().await.context("reading the provider's answer")?;
    if !status.is_success() {
        bail!("provider answered {status}: {}", body.get("error").map(|e| e.to_string()).unwrap_or_default().chars().take(200).collect::<String>());
    }
    body.pointer("/choices/0/message/content").and_then(|v| v.as_str()).map(str::to_owned).ok_or_else(|| anyhow!("no message in the provider's answer"))
}

pub async fn verdict(cfg: &AiConfig, ctx: &Value) -> Result<Verdict> {
    let text = complete(cfg, SYSTEM_PROMPT, &serde_json::to_string_pretty(ctx)?).await?;
    parse_verdict(&text)
}

/// Something that can advise on the contextual risk; the planner is synchronous, so this is too.
pub trait Advisor {
    fn contextual(&self, ctx: &Value) -> Result<Verdict>;
    fn label(&self) -> String;
}

/// The real provider, called from the planner's blocking database thread.
pub struct Provider(pub AiConfig);

impl Advisor for Provider {
    fn contextual(&self, ctx: &Value) -> Result<Verdict> {
        let h = tokio::runtime::Handle::try_current().map_err(|_| anyhow!("no async runtime"))?;
        h.block_on(verdict(&self.0, ctx))
    }
    fn label(&self) -> String {
        self.0.model.clone()
    }
}

/// Apply the AI's contextual risk to a deterministic assessment (or record why it could not be used).
pub fn apply(def: &PolicyDef, mut a: Assessment, advisor: Option<&dyn Advisor>, ctx: &Value) -> Assessment {
    let Some(adv) = advisor else {
        a.rationale.insert(0, "AI mode requested but no AI provider is configured (Settings > AI); deterministic engine used".into());
        return a;
    };
    match adv.contextual(ctx) {
        Ok(v) => {
            let base = a.contextual_risk;
            a.engine = "ai".into();
            // Guardrail: a model may raise the risk freely, but lowering it is where a mistake (a hallucinated "not
            // exposed", say) leaves a vulnerable machine waiting; so it may go at most one level below the rules.
            let floor = lower(base);
            let clamped = v.contextual_risk.rank() < floor.rank();
            a.contextual_risk = if clamped { floor } else { v.contextual_risk };
            let (action, decision) = risk::decide(def, a.contextual_risk, a.stability_risk);
            a.action = action;
            a.matched_decision = decision;
            let mut why = vec![format!("AI ({}) contextual risk {} (deterministic baseline {}), confidence {:.0}%", adv.label(), v.contextual_risk.as_str(), base.as_str(), v.confidence * 100.0)];
            if clamped {
                why.push(format!("AI may lower the risk by one level at most: kept at {}", floor.as_str()));
            }
            why.extend(v.rationale.into_iter().map(|r| format!("AI: {r}")));
            a.rationale.splice(0..0, why);
        }
        Err(e) => {
            a.rationale.insert(0, format!("AI analysis failed ({e:#}); deterministic engine used"));
        }
    }
    a
}

/// One level down (Low stays Low).
pub fn lower(l: RiskLevel) -> RiskLevel {
    match l {
        RiskLevel::Critical => RiskLevel::High,
        RiskLevel::High => RiskLevel::Medium,
        _ => RiskLevel::Low,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prof(id: &str, tier: &str, enabled: bool) -> Value {
        json!({ "id": id, "name": id, "tier": tier, "base_url": format!("http://{id}/v1"), "model": "m", "api_key": "k", "enabled": enabled })
    }

    #[test]
    fn legacy_setting_becomes_one_profile_for_both_uses() {
        let legacy = json!({ "enabled": true, "provider": "openai_compatible", "base_url": "http://x/v1", "model": "qwen", "api_key": "sek", "timeout_secs": 30 });
        let n = normalize_setting(&legacy);
        assert_eq!(n["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(n["use"], json!({ "context_validation": "default", "docker_upgrade": "default", "docker_advice": "default" }));
        for uc in UseCase::ALL {
            let c = AiConfig::for_use(&legacy, uc).expect("legacy config still works");
            assert_eq!((c.base_url.as_str(), c.model.as_str(), c.api_key.as_str(), c.timeout_secs), ("http://x/v1", "qwen", "sek", 30));
        }
        // switched off or empty legacy configs stay off
        assert!(AiConfig::for_use(&json!({ "enabled": false, "base_url": "http://x/v1", "model": "q" }), UseCase::DockerUpgrade).is_none());
        assert!(AiConfig::for_use(&json!({ "enabled": false, "base_url": "", "model": "", "api_key": "" }), UseCase::DockerUpgrade).is_none());
        assert_eq!(normalize_setting(&json!({ "enabled": false, "base_url": "", "model": "", "api_key": "" })), json!({ "profiles": [], "use": {} }));
        // normalizing is idempotent
        assert_eq!(normalize_setting(&n), n);
    }

    #[test]
    fn profiles_parse_with_defaults() {
        let n = normalize_setting(&json!({ "profiles": [ { "name": "a", "base_url": "u", "model": "m", "tier": "weird", "enabled": true }, "junk" ] }));
        let p = &n["profiles"][0];
        assert_eq!(n["profiles"].as_array().unwrap().len(), 1);
        assert!(!p["id"].as_str().unwrap().is_empty(), "id generated");
        assert_eq!(p["tier"], json!("simple"), "unknown tier falls back");
        assert_eq!(AiConfig::for_use(&n, UseCase::ContextValidation).unwrap().timeout_secs, 90);
    }

    #[test]
    fn selection_prefers_the_mapping_then_the_tier_then_anything() {
        let s = json!({ "profiles": [prof("cheap", "simple", true), prof("big", "complex", true), prof("off", "complex", false)], "use": {} });
        let id = |s: &Value, uc| AiConfig::resolve_profile(s, uc).map(|p| p["id"].as_str().unwrap().to_string());
        assert_eq!(id(&s, UseCase::ContextValidation).as_deref(), Some("cheap"));
        assert_eq!(id(&s, UseCase::DockerUpgrade).as_deref(), Some("big"));
        assert_eq!(id(&s, UseCase::DockerAdvice).as_deref(), Some("big"), "resolves like the upgrade plan: complex tier first");
        let advice_off = json!({ "profiles": s["profiles"], "use": { "docker_advice": "off" } });
        assert_eq!(id(&advice_off, UseCase::DockerAdvice), None, "mapped to a switched-off profile: no AI for it");
        // explicit mapping wins over the tier
        let mapped = json!({ "profiles": s["profiles"], "use": { "context_validation": "big" } });
        assert_eq!(id(&mapped, UseCase::ContextValidation).as_deref(), Some("big"));
        // a mapped profile that is switched off means no AI for that use
        let off = json!({ "profiles": s["profiles"], "use": { "docker_upgrade": "off" } });
        assert_eq!(id(&off, UseCase::DockerUpgrade), None);
        // a dangling mapping falls back to the tier
        let dangling = json!({ "profiles": s["profiles"], "use": { "docker_upgrade": "gone" } });
        assert_eq!(id(&dangling, UseCase::DockerUpgrade).as_deref(), Some("big"));
        // no profile of the tier: any enabled one
        let only_simple = json!({ "profiles": [prof("cheap", "simple", true)] });
        assert_eq!(id(&only_simple, UseCase::DockerUpgrade).as_deref(), Some("cheap"));
        // nothing enabled: none
        assert_eq!(id(&json!({ "profiles": [prof("x", "simple", false)] }), UseCase::ContextValidation), None);
        assert!(AiConfig::for_profile(&s, "off").is_none() && AiConfig::for_profile(&s, "big").is_some());
    }
}
