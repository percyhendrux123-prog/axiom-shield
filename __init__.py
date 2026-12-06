"""Hermes plugin entry."""
import logging


def register(ctx):
    from .axiom_shield.hermes.hook import DEFAULTS, ShieldHooks
    from .axiom_shield.hermes.taint_hook import TaintHooks
    from .axiom_shield.taint.gate import Settings

    try:
        config = {key: ctx.get_config(key, default=value) for key, value in DEFAULTS.items()}
    except Exception:
        hook = ShieldHooks(config_error=True)
    else:
        hook = ShieldHooks(config)
    try:
        settings = Settings.load({key: ctx.get_config(key, default=value) for key, value in Settings.defaults().items()})
    except Exception:
        logging.getLogger(__name__).warning("Axiom Shield: invalid taint configuration; using strict/session.")
        settings = Settings(taint_scope="session")

    pinning = "pinning" in settings.modules
    taint = (TaintHooks(settings, hook.config["pin_dir"], provenance=lambda name: hook.adapter.classify(
        name, core_toolsets=hook.config["core_toolsets"]), native_kanban=lambda: hook.adapter.is_builtin("kanban_show"))
        if "taint" in settings.modules else None)

    def pre(tool_name, args, **kw):
        # Even with pinning disabled, keep the pin-directory/owner-command guard.
        if pinning:
            directive = hook.pre_tool_call(tool_name, args, **kw)
            if directive is not None:
                return directive
        else:
            try:
                if hook._guard(tool_name, args, hook._directory()):
                    return {"action": "block", "message": "Axiom Shield blocked access to its pin store or approval command."}
            except Exception:
                return {"action": "block", "message": "Axiom Shield could not verify its pin directory."}
        return taint.pre_tool_call(tool_name, args, **kw) if taint else None

    def start(**kw):
        if taint:
            taint.on_session_start(**kw)
        if pinning:
            hook.on_session_start(**kw)

    ctx.register_hook("pre_tool_call", pre)
    ctx.register_hook("on_session_start", start)
    if taint:
        ctx.register_hook("post_tool_call", taint.post_tool_call)
        ctx.register_hook("pre_llm_call", taint.pre_llm_call)
