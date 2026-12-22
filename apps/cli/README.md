# Z-yron CLI Agent Bridge

The bridge connects a user-managed local agent CLI to the Z-yron Universal Agent Hub. It polls only tasks explicitly dispatched to the registered connection and returns bounded output.

## Install and run

From the repository root:

    python -m pip install httpx
    PYTHONPATH=apps/cli python -m zyron_cli --api-url https://your-zyron-api.example --token "$ZYRON_AGENT_TOKEN" --command claude --arg=-p

For Codex or Gemini, use --command codex or --command gemini. Supply fixed CLI arguments with repeated --arg options where the installed CLI supports non-interactive mode. Confirm the exact flags and output behavior for your installed CLI version.

The bridge never invokes a shell. It uses an explicit executable resolved from PATH, passes the task prompt on stdin, enforces a timeout, caps stdout and stderr, and reports safe error codes. Keep the agent token private; revoke the connection immediately if it is exposed.

This is a local execution bridge: the user's machine runs their own CLI and retains their provider credentials. Z-yron does not receive or store provider API keys. Run the bridge under a dedicated OS account with least privilege and access only to the user's authorized project workspace.
