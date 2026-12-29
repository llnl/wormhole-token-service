from dynaconf import Dynaconf, Validator

settings = Dynaconf(
    envvar_prefix="DYNACONF",
    settings_files=[
        "token_service/config/settings.toml",
        "settings.local.toml",
        ".secrets.toml",
    ],
    environments=True,
    validators=[
        Validator(
            "TOKEN",
            condition=lambda token: (
                token.max_lifetime_days <= token.attestation.period_days
            ),
            messages={
                "condition": "TOKEN.max_lifetime_days must not exceed TOKEN.attestation.period_days"
            },
        ),
        Validator("TOKEN.attestation.grace_days", gte=0),
    ],
)
settings.validators.validate()

# `envvar_prefix` = export envvars with `export DYNACONF_FOO=bar`.
# `settings_files` = Load these files in the order.
