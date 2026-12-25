use super::*;

const fn console_case(id: &'static str) -> ProtocolCase {
    ProtocolCase {
        id: ProtocolCaseId::new(id),
        group: "oidc-console",
        capabilities: &[
            ProtocolCapability::S3,
            ProtocolCapability::AdminApi,
            ProtocolCapability::Iam,
            ProtocolCapability::Oidc,
            ProtocolCapability::ExternalIdp,
        ],
        variants: ACCESS_DENIED_VARIANTS,
        ..oidc_web_identity_case()
    }
}

const fn oidc_config_preservation_case() -> ProtocolCase {
    ProtocolCase {
        id: ProtocolCaseId::new(OIDC_CONFIG_UPDATE_PRESERVATION),
        group: "oidc-config",
        capabilities: &[
            ProtocolCapability::S3,
            ProtocolCapability::AdminApi,
            ProtocolCapability::Iam,
            ProtocolCapability::Oidc,
            ProtocolCapability::ExternalIdp,
        ],
        variants: DEFAULT_SUCCESS_VARIANTS,
        ..oidc_web_identity_case()
    }
}

pub(super) const OIDC_CASES: &[ProtocolCase] = &[
    oidc_config_preservation_case(),
    console_case(OIDC_CONSOLE_DISTRIBUTED),
    console_case(OIDC_CONSOLE_ISOLATION),
    console_case(OIDC_CONSOLE_LOGIN),
    ProtocolCase {
        variants: ACCESS_DENIED_VARIANTS,
        ..oidc_web_identity_case()
    },
];

pub(super) const SIGNED_STS_CASES: &[ProtocolCase] = &[
    sts_case(STS_ASSUME_ROLE_BASIC, "sts-assume-role"),
    ProtocolCase {
        variants: EXPIRED_TOKEN_VARIANTS,
        ..sts_expiration_case()
    },
    ProtocolCase {
        variants: ACCESS_DENIED_VARIANTS,
        ..sts_case(STS_SESSION_POLICY_DENY_PUT, "sts-session-policy")
    },
    ProtocolCase {
        variants: ACCESS_DENIED_VARIANTS,
        ..sts_case(STS_SESSION_POLICY_NARROWS_ROLE, "sts-session-policy")
    },
];
