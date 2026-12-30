install(TARGETS flayer RUNTIME DESTINATION bin)
foreach(resource IN ITEMS
    tools/edge_health.py tools/metrics.py tools/metrics_fields.py tools/metrics_network.py
    tools/service.py tools/service_files.py tools/service_managers.py
    tools/service_runtime.py tools/service_reload.py
    tools/control.py tools/control_client.py tools/control_common.py tools/control_owner.py
    tools/control_policy.py tools/control_store.py tools/control_routes.py
    panel/terminal_ui/__init__.py panel/terminal_ui/mappings.py panel/terminal_ui/operations.py
    panel/terminal_ui/paths.py panel/terminal_ui/prompts.py panel/terminal_ui/quota.py
    panel/terminal_ui/reports.py panel/terminal_ui/services.py panel/terminal_ui/subscriptions.py
    panel/terminal_ui/tools.py panel/terminal_ui/topology.py panel/terminal_ui/tunnel_wizard.py
    panel/node_config.py panel/validation.py
    panel/budget.py panel/control.py panel/demo.py panel/diagnostics.py panel/experiment.py panel/monitor.py panel/network.py
    panel/sessions.py panel/service_rows.py panel/tunnels.py panel/run.py panel/terminal.py panel/translations.py
    panel/i18n.js panel/app.js panel/budget.js panel/subscriptions.js panel/tunnels.js panel/style.css panel/index.html assets/icon.svg)
    configure_file("${resource}" "share/flayer/${resource}" COPYONLY)
    get_filename_component(folder "${resource}" DIRECTORY)
    install(FILES "${resource}" DESTINATION "share/flayer/${folder}")
endforeach()
