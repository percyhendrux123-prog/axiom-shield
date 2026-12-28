"""Hermes plugin entry."""
import logging
from inspect import Parameter, signature


def register(ctx):
    from .axiom_shield.hermes.hook import DEFAULTS, ShieldHooks
    from .axiom_shield.hermes.taint_hook import TaintHooks
    from .axiom_shield.taint.gate import Settings
    from .axiom_shield.exit.gate import MODULES, ExitSettings
    from .axiom_shield.hermes.exit_hook import ExitHooks

    try:
        config = {key: ctx.get_config(key, default=value) for key, value in DEFAULTS.items()}
    except Exception:
        hook = ShieldHooks(config_error=True)
    else:
        hook = ShieldHooks(config)
    values = {}
    try:
        values = {key: ctx.get_config(key, default=list(MODULES) if key == 'modules' else value)
                  for key, value in Settings.defaults().items()}
        modules = values['modules']
        if not isinstance(modules, (tuple, list)) or any(name not in MODULES for name in modules):
            raise ValueError('Invalid module')
        settings = Settings.load({**values, 'modules': [name for name in modules if name != 'exit']})
    except Exception:
        logging.getLogger(__name__).warning("Axiom Shield: invalid shared configuration; using strict/session and strict/hold/block.")
        settings = Settings(taint_scope="session")
        modules = MODULES
        try:
            source = ctx.get_config('canary_dir', default='')
        except Exception:
            source = ''
        exit_settings = ExitSettings(exit_preset='strict', canary_dir=source if isinstance(source, str) and '\0' not in source else '')
    else:
        exit_settings = None
        if 'exit' in modules:
            values = {}
            try:
                values = {key: ctx.get_config(key, default=value) for key, value in ExitSettings.defaults().items()}
                exit_settings = ExitSettings.load(values, allowed_hosts=settings.allowed_hosts,
                                                  workspace_roots=settings.workspace_roots)
            except Exception:
                logging.getLogger(__name__).warning('Axiom Shield: invalid exit configuration; using strict/hold/block.')
                source = values.get('canary_dir', '')
                exit_settings = ExitSettings(exit_preset='strict', canary_dir=source if isinstance(source, str) and '\0' not in source else '',
                                             allowed_hosts=settings.allowed_hosts, workspace_roots=settings.workspace_roots)

    pinning = "pinning" in modules
    exit_guard = ExitHooks(exit_settings, hook._directory, hook.adapter.is_builtin) if exit_settings else None
    class AuditedTaintHooks(TaintHooks):
        def _append(self, record):
            return super()._append(exit_guard.scrub_taint_row(record) if exit_guard else record)

    taint = (AuditedTaintHooks(settings, hook.config["pin_dir"], provenance=lambda name: hook.adapter.classify(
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
        if exit_guard:
            directive = exit_guard.pre_tool_call(tool_name, args, **kw)
            if directive is not None:
                return directive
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
    if exit_guard and exit_settings.reply_guard != 'off':
        if exit_settings.reply_guard == 'after':
            ctx.register_hook('transform_llm_output', exit_guard.transform_unheld_output)
        else:
            params = signature(ctx.register_hook).parameters
            if 'hold_stream' in params or any(p.kind == Parameter.VAR_KEYWORD for p in params.values()):
                ctx.register_hook('transform_llm_output', exit_guard.transform_llm_output, hold_stream=True)
            else:
                ctx.register_hook('transform_llm_output', exit_guard.transform_unheld_output)
                logging.getLogger(__name__).warning('Axiom Shield: this Hermes host does not expose hold_stream; '
                                                    'only the final reply is rewritten, not the live stream.')
