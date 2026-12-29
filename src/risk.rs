//! Proportionate risk scoring and normalized security provider observations.
//! Advisory risk signals never issue permanent bans or override Kelp account authority.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    #[default]
    Unknown,
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskAction {
    #[default]
    Allow,
    Observe,
    RateLimit,
    RequireVerification,
    TemporaryRestriction,
}

/// Normalized observation from local IP intelligence or external reputation providers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RiskObservation {
    pub proxy: bool,
    pub vpn: bool,
    pub hosting: bool,
    pub tor: bool,
    pub shared_nat_or_mobile: bool,
    pub authorized_qa_tunnel: bool,
    pub known_abuse: bool,
    pub reputation_score: Option<u8>,
    pub confidence: Confidence,
    pub provider_available: bool,
    pub expires_unix: u64,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct RiskContext {
    pub observation: RiskObservation,
    pub failed_logins: u8,
    pub registration_attempt: bool,
    pub atypical_session: bool,
    pub country_change: bool,
    pub local_abuse_cooldown: bool,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct RiskDecision {
    pub policy_version: u32,
    pub action: RiskAction,
    pub confidence: Confidence,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskPolicy {
    pub version: u32,
    pub reputation_threshold: u8,
    pub failure_threshold: u8,
}

impl Default for RiskPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            reputation_threshold: 80,
            failure_threshold: 4,
        }
    }
}

impl RiskPolicy {
    pub fn valid(&self) -> bool {
        self.version > 0
            && (1..=100).contains(&self.reputation_threshold)
            && (2..=50).contains(&self.failure_threshold)
    }

    /// Computes a proportionate response accounting for CGNAT, mobile, university NAT,
    /// legitimate VPNs and Kelp's authorized WireGuard QA environment.
    ///
    /// Invariant: VPN, proxy or shared-hosting classification alone NEVER blocks or bans a player.
    pub fn evaluate(&self, ctx: RiskContext) -> RiskDecision {
        let obs = ctx.observation;
        if ctx.local_abuse_cooldown {
            return RiskDecision {
                policy_version: self.version,
                action: RiskAction::TemporaryRestriction,
                confidence: Confidence::High,
            };
        }
        if obs.authorized_qa_tunnel {
            let action = if ctx.failed_logins >= self.failure_threshold {
                RiskAction::RateLimit
            } else {
                RiskAction::Allow
            };
            return RiskDecision {
                policy_version: self.version,
                action,
                confidence: Confidence::High,
            };
        }

        let anonymizer = obs.proxy || obs.vpn || obs.hosting || obs.tor;
        let high_abuse = obs.known_abuse
            || obs
                .reputation_score
                .is_some_and(|score| score >= self.reputation_threshold);
        let repeated_failures = ctx.failed_logins >= self.failure_threshold;
        let session_anomaly = ctx.atypical_session || ctx.country_change;

        let (action, confidence) = if high_abuse && repeated_failures {
            (RiskAction::TemporaryRestriction, Confidence::High)
        } else if (high_abuse && (ctx.registration_attempt || !obs.shared_nat_or_mobile))
            || (repeated_failures && (anonymizer || session_anomaly))
        {
            (
                RiskAction::RequireVerification,
                obs.confidence.max(Confidence::Medium),
            )
        } else if repeated_failures || (high_abuse && obs.shared_nat_or_mobile) {
            // Shared CGNAT/mobile/university networks degrade to RateLimit rather than blocking neighbors.
            (RiskAction::RateLimit, Confidence::Medium)
        } else if anonymizer || session_anomaly {
            // Legitimate VPN / proxy / hosting usage without local abuse is observed, never blocked.
            (RiskAction::Observe, obs.confidence.max(Confidence::Low))
        } else {
            (RiskAction::Allow, obs.confidence)
        };

        RiskDecision {
            policy_version: self.version,
            action,
            confidence,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpn_proxy_hosting_and_shared_nat_never_ban_clean_players() {
        let policy = RiskPolicy::default();
        for mask in 1..16u8 {
            let decision = policy.evaluate(RiskContext {
                observation: RiskObservation {
                    proxy: mask & 1 != 0,
                    vpn: mask & 2 != 0,
                    hosting: mask & 4 != 0,
                    tor: mask & 8 != 0,
                    provider_available: true,
                    confidence: Confidence::Medium,
                    ..Default::default()
                },
                ..Default::default()
            });
            assert_eq!(decision.action, RiskAction::Observe);
        }

        // CGNAT / mobile network with elevated IP reputation score degrades to RateLimit, not restriction.
        let cgnat = policy.evaluate(RiskContext {
            observation: RiskObservation {
                shared_nat_or_mobile: true,
                reputation_score: Some(90),
                provider_available: true,
                confidence: Confidence::Medium,
                ..Default::default()
            },
            ..Default::default()
        });
        assert_eq!(cgnat.action, RiskAction::RateLimit);

        // Authorized WireGuard QA tunnel stays Allow unless local login failures exceed threshold.
        let wg = policy.evaluate(RiskContext {
            observation: RiskObservation {
                authorized_qa_tunnel: true,
                ..Default::default()
            },
            ..Default::default()
        });
        assert_eq!(wg.action, RiskAction::Allow);
    }
}
