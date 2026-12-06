"""Hermes plugin entry."""


def register(ctx):
    from .axiom_shield.hermes.hook import DEFAULTS, ShieldHooks

    try:
        config = {key: ctx.get_config(key, default=value) for key, value in DEFAULTS.items()}
    except Exception:
        hook = ShieldHooks(config_error=True)
    else:
        hook = ShieldHooks(config)
    ctx.register_hook("pre_tool_call", hook.pre_tool_call)
    ctx.register_hook("on_session_start", hook.on_session_start)
