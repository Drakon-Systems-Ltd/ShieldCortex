# Cloud Server Quickstart

Use this path when you want always-on Linux servers, remote boxes, or cloud VMs to stay connected to your ShieldCortex Cloud account.

The important distinction is:

- machine uptime is not enough
- ShieldCortex Cloud marks a device **online** only when it receives a recent ShieldCortex heartbeat

## What you need on each server

1. ShieldCortex `3.4.29` or newer
2. an Enterprise licence key (grandfathered Team keys keep working) — sales@drakonsystems.com
3. a cloud API key with sync access
4. the persistent headless worker service

> [!IMPORTANT]
> Every local feature is free, but servers and fleets are an Enterprise capability. A server needs an Enterprise licence (or a grandfathered Team key) to appear in ShieldCortex Cloud and stay online there — contact sales@drakonsystems.com.

## Install

```bash
npm install -g shieldcortex@latest
```

## Connect the server to your account

```bash
shieldcortex license activate <enterprise-key>
shieldcortex config --cloud-api-key <cloud-api-key>
shieldcortex config --cloud-enable
shieldcortex service install --headless
```

If you already installed the service on an older version, rebuild it:

```bash
shieldcortex service repair --headless
```

## Verify

```bash
shieldcortex --version
shieldcortex license status
shieldcortex config --cloud-status
shieldcortex service status
```

You want to see:

- `Tier: Enterprise` (or a grandfathered Team tier)
- `Cloud Enabled: Yes`
- API key present
- `Mode: worker`
- `Running: yes`

If you manage keys in ShieldCortex Cloud, remember that keys are scope-based. A valid Enterprise licence is necessary but not sufficient on its own if the selected key cannot access the required cloud surfaces.

## Linux note

On headless Ubuntu or other Linux servers, keep the user service alive without an interactive login:

```bash
sudo loginctl enable-linger <user>
```

ShieldCortex tries to enable linger during `service install --headless`, but some environments require running that command explicitly.

## What the check-in sends

The background service (`shieldcortex service install`, with or without `--headless`) and a running `shieldcortex dashboard`, `shieldcortex api` or `shieldcortex worker` check in with Cloud every 5 minutes. They do so only when Cloud is on, has a key, and your licence includes Cloud sync. Connecting only the Claude Code hooks, the MCP server or the OpenClaw plugin does not send a check-in.

Each check-in sends:

- the device ID, the device name (the computer's name, unless you set another) and the platform, for example `linux/x64`
- the ShieldCortex version
- for each of Claude Code, OpenClaw and Hermes found on this computer, whether its guard is `on`, `off` or `unknown`

```json
{
  "device_id": "0b0f3c1e-5d0c-4c57-9a55-2f1f0f6f7a11",
  "device_name": "build-server",
  "platform": "linux/x64",
  "guard_version": "5.33.2",
  "agents": [
    { "kind": "claude_code", "guard": "on" },
    { "kind": "openclaw", "guard": "unknown" }
  ]
}
```

- `on`: the guard is connected, set to enforce, running and up to date.
- `off`: the guard is switched off, not loaded or not connected, and no current report from the agent says otherwise.
- `unknown`: anything else. That includes watch-only, enforce-when-ready, an older plugin still running, settings that cannot be read or checked, an agent that has not reported lately, and settings that disagree with what the agent reports.

These come from the same readings as `shieldcortex doctor`. Run it to see more detail.

- For Claude Code, the readings are your user settings (`~/.claude/settings.json`), the ShieldCortex config, and what the guard reported on tool calls in the last day. After you turn the guard off, it can read `unknown` for up to a day, until earlier reports are out of date.
- For OpenClaw, the settings read are those of the main profile (`~/.openclaw`).
- An agent with several profiles is listed once. For OpenClaw and Hermes it is `on` only when every profile found on this computer has a current report that its guard is on, and `off` only when the guard is shown to be off for every one of them. Otherwise it is `unknown`. A profile that is not running, or a leftover profile folder that still holds its settings, can cause that.
- On macOS and Windows, OpenClaw and Hermes are never `on`, because ShieldCortex cannot confirm there that the program which reported is still running.

This part is made in a short-lived process of its own. If it cannot be made within 5 seconds, the check-in goes out without the version and the list.

The check-in does not send commands, prompts, file names, paths, project names, profile names or settings. Scan results and memories are sent separately, by the sync settings you choose.

## Troubleshooting

### Device still shows offline in ShieldCortex Cloud

Usually one of these is true:

- the server is still on the Free tier
- cloud sync is disabled locally
- the cloud API key was never configured
- the old dashboard-style service is still installed instead of the worker

Check:

```bash
shieldcortex license status
shieldcortex config --cloud-status
shieldcortex service status
```

### Device is running but cloud still says stale

Wait a few minutes. The cloud UI depends on heartbeat time, not immediate registration.

### Service says running but nothing reaches cloud

That almost always means the service is alive but ShieldCortex is not enrolled in your account yet. Re-check licence and cloud config first, not systemd.
