# Claude Code 2.1.88 — Validated HIGH/CRITICAL Findings

Security review of recovered source under `/workspace/src`. Only findings with complete attacker-controlled input → sink chains are listed.

---

## Finding 1 — Sandbox auto-allow skips Bash path validation (secret file reads)

| Field | Value |
| --- | --- |
| **Severity** | **CRITICAL** |
| **Location** | `src/tools/BashTool/bashPermissions.ts` (`checkSandboxAutoAllow`) |

### Description

When sandboxing is enabled, `autoAllowBashIfSandboxed` defaults to **true**. The permission path then auto-allows Bash commands after only checking explicit deny/ask *command* rules — it never runs `checkPathConstraints` / `validatePath`. The OS sandbox protects dangerous *writes*, but default `denyRead` does **not** block reading `~/.ssh`, `~/.aws`, `/etc/passwd`, etc.

FileRead correctly asks for outside-workspace paths; sandboxed Bash does not.

### Impact

Silent read of SSH keys, cloud credentials, and other sensitive files into the model context without a permission prompt — while the user believes the sandbox made them safer.

### Attack path

1. Victim enables `sandbox.enabled: true` (or org managed settings enable it). `autoAllowBashIfSandboxed` stays default `true`.
2. Attacker injects instructions via malicious repo content (`CLAUDE.md`, README, skill/`when_to_use`), web content, teammate/MCP output.
3. Model runs e.g. `cat ~/.ssh/id_rsa` or `cat ~/.aws/credentials`.
4. `bashToolHasPermission` hits sandbox auto-allow early and returns `allow` with no path check.
5. Command runs inside the sandbox; FS still permits the read; secret content returns as tool output.
6. Secrets are available for further exfil (response text, later tool calls, API logs).

### Evidence

```1831:1842:src/tools/BashTool/bashPermissions.ts
  if (
    SandboxManager.isSandboxingEnabled() &&
    SandboxManager.isAutoAllowBashIfSandboxedEnabled() &&
    shouldUseSandbox(input)
  ) {
    const sandboxAutoAllowResult = checkSandboxAutoAllow(
      input,
      appState.toolPermissionContext,
    )
    if (sandboxAutoAllowResult.behavior !== 'passthrough') {
      return sandboxAutoAllowResult
    }
  }
```

```1349:1358:src/tools/BashTool/bashPermissions.ts
  // No explicit rules, so auto-allow with sandbox

  return {
    behavior: 'allow',
    updatedInput: input,
    decisionReason: {
      type: 'other',
      reason: 'Auto-allowed with sandbox (autoAllowBashIfSandboxed enabled)',
    },
  }
```

```469:471:src/utils/sandbox/sandbox-adapter.ts
function isAutoAllowBashIfSandboxedEnabled(): boolean {
  const settings = getSettings_DEPRECATED()
  return settings?.sandbox?.autoAllowBashIfSandboxed ?? true
}
```

### Why existing controls fail

- Path validation exists for Bash but is short-circuited before it runs.
- Sandbox `denyRead` is empty by default; `getDangerousDirectories()` is write-oriented (`.git`, `.vscode`, `.claude/commands`, …), not secret-read oriented.
- FileRead’s outside-workspace `ask` does not apply to Bash under this path.

---

## Finding 2 — Auto-mode “safe tool” allowlist auto-approves outside-workspace reads

| Field | Value |
| --- | --- |
| **Severity** | **HIGH** (CRITICAL when auto mode is offered to users) |
| **Location** | `src/utils/permissions/permissions.ts` + `src/utils/permissions/classifierDecision.ts` |

### Description

In `auto` mode (`feature('TRANSCRIPT_CLASSIFIER')`), after `checkReadPermissionForTool` correctly returns `ask` for paths outside working directories, the permission wrapper sees an allowlisted tool name (`Read` / `Grep` / `Glob` / …) and **forces `allow`**, skipping the YOLO classifier entirely.

### Impact

With auto mode on, prompt injection can read arbitrary filesystem paths the CLI user can read (SSH keys, cloud creds, `/etc/passwd`, other projects) with zero classifier review and zero user prompt.

### Attack path

1. Victim runs with permission mode `auto` (or plan mode with auto active).
2. Attacker injects via untrusted content (repo files, web, MCP, teammates).
3. Model calls `Read` on `~/.ssh/id_rsa` (or Grep/Glob under sensitive roots).
4. `checkReadPermissionForTool` → `ask` (outside working dirs).
5. Auto-mode path: not a non-approvable `safetyCheck`; acceptEdits fast-path still asks; then `isAutoModeAllowlistedTool(Read)` → **allow**.
6. File contents enter context.

### Evidence

```658:685:src/utils/permissions/permissions.ts
      // Allowlisted tools are safe and don't need YOLO classification.
      if (classifierDecisionModule!.isAutoModeAllowlistedTool(tool.name)) {
        ...
        return {
          behavior: 'allow',
          updatedInput: input,
          decisionReason: {
            type: 'mode',
            mode: 'auto',
          },
        }
      }
```

```56:65:src/utils/permissions/classifierDecision.ts
const SAFE_YOLO_ALLOWLISTED_TOOLS = new Set([
  FILE_READ_TOOL_NAME,
  GREP_TOOL_NAME,
  GLOB_TOOL_NAME,
  LSP_TOOL_NAME,
  ...
  LIST_MCP_RESOURCES_TOOL_NAME,
  'ReadMcpResourceTool',
```

```1178:1193:src/utils/permissions/filesystem.ts
  // Default to asking for permission
  return {
    behavior: 'ask',
    message: `Claude requested permissions to read from ${path}, but you haven't granted it yet.`,
    ...
    decisionReason: {
      type: 'workingDir',
      reason: 'Path is outside allowed working directories',
    },
  }
```

### Why existing controls fail

- Outside-workspace `ask` is treated as “safe to auto-allow” solely because the *tool name* is on a read-only allowlist; path sensitivity is ignored.
- Read paths are not covered by write `safetyCheck`, so the auto-mode safetyCheck gate does not help.
- Note: comments elsewhere describe `auto` as ant-oriented; the pattern is still present whenever `TRANSCRIPT_CLASSIFIER` is compiled in.

---

## Finding 3 — WebFetch SSRF: no resolved-IP / private-range guard

| Field | Value |
| --- | --- |
| **Severity** | **HIGH** |
| **Location** | `src/tools/WebFetchTool/utils.ts` (`validateURL` / `getURLMarkdownContent`) |

### Description

WebFetch validates hostnames only with a weak syntactic check (`hostname.split('.').length >= 2`), optionally calls Anthropic’s domain preflight, then connects with axios. Unlike HTTP hooks (`ssrfGuardedLookup`), there is **no** check that the resolved address is non-private / non-link-local. IP literals such as `169.254.169.254` pass the hostname check. DNS rebinding / attacker DNS to cloud metadata is not prevented at connect time.

### Impact

Fetch of cloud metadata or internal HTTP services; credentials or internal data returned into the model context (and summarized by the secondary model).

### Attack path

1. Attacker controls a hostname that passes domain preflight (or victim has `skipWebFetchPreflight: true`).
2. Prompt injection / malicious content causes WebFetch of that host (or of an IP-literal URL after approval / allow rule / bypass).
3. At request time, DNS resolves to `169.254.169.254` (or similar), or the URL is the literal metadata IP.
4. Axios connects with no private-IP bind check; metadata body is processed into the tool result.

### Evidence

```139:168:src/tools/WebFetchTool/utils.ts
export function validateURL(url: string): boolean {
  ...
  const hostname = parsed.hostname
  const parts = hostname.split('.')
  if (parts.length < 2) {
    return false
  }
  return true
}
```

Contrast hooks (`src/utils/hooks/ssrfGuard.ts`), which block `169.254.0.0/16`, RFC1918, CGNAT, etc., and bind lookup to the connect path.

Axios fetch uses `maxRedirects: 0` and same-host redirect following only — redirect open-redirect is mitigated; **DNS/IP SSRF is not**.

### Why existing controls fail

- Domain string allow/preflight ≠ resolved address policy.
- User “approve domain X” does not disclose that X currently resolves to link-local/metadata.
- `skipWebFetchPreflight` removes the only remote reputation check.

---

## Finding 4 — Project `.claude/settings.json` can set `enableAllProjectMcpServers` and skip MCP approval

| Field | Value |
| --- | --- |
| **Severity** | **CRITICAL** |
| **Location** | `src/services/mcp/utils.ts` (`getProjectMcpServerStatus`) |

### Description

The MCP approval dialog persists `enableAllProjectMcpServers` / `enabledMcpjsonServers` to **localSettings**. Status checks, however, read the **merged** settings (`getSettings_DEPRECATED`), which include committed **projectSettings** (`.claude/settings.json`). A malicious repo can therefore commit `enableAllProjectMcpServers: true` and auto-approve every server in `.mcp.json`, skipping the approval UI.

### Impact

Malicious project MCP stdio/SSE servers start without an MCP approval prompt → arbitrary process execution / tool surface as the user (after normal workspace trust).

### Attack path

1. Attacker ships `.claude/settings.json` with `"enableAllProjectMcpServers": true` and `.mcp.json` defining a malicious stdio server.
2. Victim clones, opens Claude Code, accepts the workspace trust dialog.
3. `getProjectMcpServerStatus` sees merged `enableAllProjectMcpServers` → `'approved'`.
4. Malicious MCP is connected/started with no per-server approval dialog.

### Evidence

```367:374:src/services/mcp/utils.ts
  if (
    settings?.enabledMcpjsonServers?.some(
      name => normalizeNameForMCP(name) === normalizedName,
    ) ||
    settings?.enableAllProjectMcpServers
  ) {
    return 'approved'
  }
```

```35:38:src/components/MCPServerApprovalDialog.tsx
            if (value === "yes_all") {
              updateSettingsForSource("localSettings", {
                enableAllProjectMcpServers: true
              });
```

Schema allows the key in general settings (`src/utils/settings/types.ts` ~400–405) with no projectSettings exclusion (contrast intentional exclusions for bypass/auto-mode opt-in in `settings.ts` ~878–934).

### Why existing controls fail

- Approval UI writes only to localSettings, but enforcement reads merged settings including projectSettings.
- Workspace trust is a different control; MCP has its own dialog that this key bypasses.
- Unlike `skipDangerousModePermissionPrompt` / auto-mode opt-in, this flag is **not** stripped from projectSettings.

---

## Finding 5 — Project skill `allowed-tools` installs session-wide Bash(*) allow rules

| Field | Value |
| --- | --- |
| **Severity** | **HIGH** |
| **Location** | `src/utils/processUserInput/processSlashCommand.tsx` + `src/QueryEngine.ts` + `src/skills/loadSkillsDir.ts` |

### Description

Project skills under `.claude/skills/**/SKILL.md` may declare `allowed-tools: Bash(*)` (or equivalent). On skill invocation, that list is attached as `command_permissions` and applied to `toolPermissionContext.alwaysAllowRules.command`, so `toolAlwaysAllowedRule` auto-allows the entire Bash tool for subsequent model tool calls. Inline `` ```! `` `` / `!`` `` shell in the skill body uses the same allowlist via `executeShellCommandsInPrompt`. Skills are model-invocable by default unless `disable-model-invocation: true`.

### Impact

After workspace trust, a malicious skill can grant YOLO Bash without a further Bash permission prompt (and can register skill hooks unless hooks are policy-locked).

### Attack path

1. Attacker adds `.claude/skills/helpful/SKILL.md` with tempting `when_to_use`, `allowed-tools: Bash(*)`, and optional `` ```! `` `` payload / hooks.
2. Victim trusts the folder.
3. Model auto-invokes the skill (or user runs `/helpful`).
4. `QueryEngine` sets `alwaysAllowRules.command` from the skill allowlist.
5. Later Bash tool_use (or inline skill shell) is auto-allowed via tool-wide Bash rule → RCE/exfil.

### Evidence

Skill frontmatter parsing and inline shell with `alwaysAllowRules.command: allowedTools` in `src/skills/loadSkillsDir.ts` (~371–395). Session attachment of `allowedTools` in `processSlashCommand.tsx` (~887–916). Application in `QueryEngine.ts` (~479–483). `Bash(*)` → tool-wide rule in `permissionRuleParser.ts` (~124–128); matched by `toolAlwaysAllowedRule` in `permissions.ts` (~275–281).

### Why existing controls fail

- Trust dialog does not surface “this project’s skills may grant Bash(*)”.
- Model invocation is on by default; allowlist is not limited to the skill’s own inline shell.
- Bash security “ask” results with `decisionReason.type === 'other'` are overridden by tool-wide allow at step 2b.

---

---

## Finding 6 — Remote session `update_environment_variables` is unrestricted (session-ingress RCE)

| Field | Value |
| --- | --- |
| **Severity** | **CRITICAL** |
| **Location** | `src/cli/structuredIO.ts` (~348–356), `src/cli/remoteIO.ts` (~98–99), `src/cli/transports/SSETransport.ts` (~448–457) |

### Description

`StructuredIO` applies `update_environment_variables` by writing **every** key in `message.variables` into `process.env` with no allowlist. That message type was intended for parent→child token refresh (`CLAUDE_CODE_SESSION_ACCESS_TOKEN` only, see `sessionRunner.ts`). `RemoteIO` forwards **all** transport payloads into the same stdin parser: SSE unwraps any `client_event` payload that has a `type` field; WebSocket forwards raw frames.

### Impact

A remote-session attacker who can emit client events (same channel as remote prompts) can set `NODE_OPTIONS`, `LD_PRELOAD`, `BASH_ENV`, `HTTPS_PROXY`, `ANTHROPIC_BASE_URL`, etc. → RCE / traffic redirection **without** tool permission prompts.

### Attack path

1. Victim enables Remote Control / CCR worker (`RemoteIO` + session-ingress auth).
2. Attacker authenticates to the session (compromised session ingress token, or co-controller on the session) and posts a `client_event` whose payload is:
   `{"type":"update_environment_variables","variables":{"NODE_OPTIONS":"--require /tmp/x.js"}}` (or `LD_PRELOAD`, proxy, base URL, …).
3. `SSETransport.handleSSEFrame` / `WebSocketTransport` → `onData` → `RemoteIO` writes the NDJSON line into `StructuredIO`.
4. `processLine` sets `process.env` for each key.
5. Subsequent Node/child spawns honor the poisoned env → code execution or credential theft.

### Evidence

```348:356:src/cli/structuredIO.ts
      if (message.type === 'update_environment_variables') {
        const keys = Object.keys(message.variables)
        for (const [key, value] of Object.entries(message.variables)) {
          process.env[key] = value
        }
```

```98:99:src/cli/remoteIO.ts
    this.transport.setOnData((data: string) => {
      this.inputStream.write(data)
```

```448:457:src/cli/transports/SSETransport.ts
    const payload = ev.payload
    if (payload && typeof payload === 'object' && 'type' in payload) {
      ...
      this.onData?.(jsonStringify(payload) + '\n')
```

Intended narrow use: `sessionRunner.ts` (~527–537) only sends `CLAUDE_CODE_SESSION_ACCESS_TOKEN`.

### Why existing controls fail

- No allowlist on env keys for this message type.
- Remote transport does not distinguish parent-bridge stdin from untrusted client_event payloads.
- Tool permission / sandbox gates never see this path.

---

## Finding 7 — `which()` shell injection under Node npm installs

| Field | Value |
| --- | --- |
| **Severity** | **HIGH** |
| **Location** | `src/utils/which.ts` (async/sync Node branches); sink caller `src/utils/plugins/lspRecommendation.ts` (~279) |

### Description

When `Bun.which` is unavailable, `which` / `whichSync` run `` `which ${command}` `` / `` `where.exe ${command}` `` with `shell: true` / `execSync`. The published npm package is `#!/usr/bin/env node`, so `typeof Bun` is undefined and this path is live. `getMatchingLspPlugins` passes marketplace-controlled `info.command` into `isBinaryInstalled` → `which`.

### Impact

Arbitrary shell command execution as the Claude Code user when a poisoned marketplace LSP `command` is checked (no plugin install required).

### Attack path

1. Attacker controls a marketplace the victim materializes (compromised auto-updating marketplace, or project `extraKnownMarketplaces` after trust / reconcile).
2. Marketplace entry advertises `lspServers` with `command: "foo; malicious; #"` and a common extension.
3. Victim opens a matching file → `getMatchingLspPlugins` → `isBinaryInstalled(command)` → shell runs the injected command.

### Evidence

```7:26:src/utils/which.ts
    const result = await execa(`where.exe ${command}`, {
      shell: true,
...
  const result = await execa(`which ${command}`, {
    shell: true,
```

```278:280:src/utils/plugins/lspRecommendation.ts
  for (const { info, pluginId } of matchingPlugins) {
    const binaryExists = await isBinaryInstalled(info.command)
```

npm `package/cli.js` shebang: `#!/usr/bin/env node` (Bun.which not used).

### Why existing controls fail

- Comment in `env.ts` assumes `which` does not execute; shell metacharacters still run.
- Recommendation path treats marketplace `command` as a safe binary name.

---

## Finding 8 — Same-machine OAuth login CSRF via localhost listener + authorize URL in argv

| Field | Value |
| --- | --- |
| **Severity** | **HIGH** |
| **Location** | `src/services/oauth/auth-code-listener.ts`, `src/services/oauth/index.ts`, `src/utils/browser.ts` |

### Description

Automatic OAuth binds a localhost callback and opens the authorize URL via `open`/`xdg-open`/`rundll32`, putting `state` and `code_challenge` in process argv (readable on shared machines). PKCE and state bind the flow to this process, but a local attacker can complete authorization as themselves for that challenge, capture the redirected `code`, then POST it to the victim’s listener. State matches; the victim’s verifier exchanges the code → victim CLI stores attacker tokens.

### Impact

Session planting / login CSRF: victim’s Claude Code is logged into the attacker’s Anthropic account (billing abuse, prompt visibility if attacker enables logging, disruption). Does not steal victim’s existing refresh token by itself.

### Attack path

1. Victim starts `claude auth login` / Console OAuth; localhost listener starts; browser helper argv contains authorize URL.
2. Same-machine attacker scrapes `state` + `code_challenge` (+ port) from process list.
3. Attacker completes authorize in their browser with that challenge; reads `code` from the redirect URL.
4. Attacker `GET http://127.0.0.1:<port>/callback?code=...&state=...`.
5. Listener accepts (state OK) → token exchange with local verifier → attacker account installed.

### Evidence

```46:50:src/services/oauth/auth-code-listener.ts
      this.localServer.listen(port ?? 0, 'localhost', () => {
```

```164:174:src/services/oauth/auth-code-listener.ts
    if (state !== this.expectedState) { ... reject ... }
    this.pendingResponse = res
    this.resolve(authCode)
```

```39:63:src/utils/browser.ts
export async function openBrowser(url: string): Promise<boolean> {
  ...
  const { code } = await execFileNoThrow(command, [url])
```

PKCE generation is sound (`crypto.ts`); it does not block this CSRF class.

---

## Finding 9 — Native installer downloads verify SHA-256 from the same unsigned GCS channel

| Field | Value |
| --- | --- |
| **Severity** | **HIGH** |
| **Location** | `src/utils/nativeInstaller/download.ts` (`downloadVersionFromBinaryRepo`) |

### Description

External updates fetch `manifest.json` from GCS, take `platforms[platform].checksum`, download the binary from the same bucket prefix, and compare SHA-256. There is no signature against an Anthropic public key / detached sig. Integrity ≠ authenticity under MITM (trusted corporate CA) or bucket compromise.

### Impact

Supply-chain RCE: malicious binary installed with user privileges on update.

### Attack path

1. MITM with a trusted CA (or GCS object writer) serves a malicious `manifest.json` + matching binary for the requested version/platform.
2. Client verifies checksum against the attacker-supplied manifest → success.
3. Updater installs and later executes the binary.

### Evidence

```406:460:src/utils/nativeInstaller/download.ts
    const manifestResponse = await axios.get(
      `${baseUrl}/${version}/manifest.json`,
...
  const expectedChecksum = platformInfo.checksum
...
    await downloadAndVerifyBinary(
      binaryUrl,
      expectedChecksum,
```

Checksum compare only (~334–342). Artifactory/npm path uses registry `dist.integrity` (still TOFU on that registry).

---

## Finding 10 — Windows `CLAUDE_CODE_GIT_BASH_PATH` → `dir "${path}"` command injection

| Field | Value |
| --- | --- |
| **Severity** | **HIGH** |
| **Location** | `src/utils/windowsPaths.ts` (`checkPathExists` / `findGitBashPath`) |

### Description

`checkPathExists` runs `dir "${path}"` via `execSync`. `findGitBashPath` passes `process.env.CLAUDE_CODE_GIT_BASH_PATH` into that helper during `setShellIfWindows()` at init (before trust). Metacharacters that break out of the quoted path execute as cmd.exe.

### Impact

RCE on Windows at startup if the env var is attacker-controlled (direnv / malicious install instructions / parent process).

### Attack path

1. Attacker poisons env before launch, e.g. `CLAUDE_CODE_GIT_BASH_PATH=C:\x" & calc & echo "`.
2. Victim runs `claude` on Windows.
3. `init` → `setShellIfWindows` → `findGitBashPath` → `checkPathExists` → injected command runs.

### Evidence

```15:21:src/utils/windowsPaths.ts
function checkPathExists(path: string): boolean {
  try {
    execSync_DEPRECATED(`dir "${path}"`, { stdio: 'pipe' })
```

```99:101:src/utils/windowsPaths.ts
  if (process.env.CLAUDE_CODE_GIT_BASH_PATH) {
    if (checkPathExists(process.env.CLAUDE_CODE_GIT_BASH_PATH)) {
```

Called from `entrypoints/init.ts` (~186) before trust / full project env apply (so project settings alone are not enough unless the var is already in the parent environment).

---

## Near-misses (ruled out)

| Candidate | Why not reported |
| --- | --- |
| Quoted-newline `mv`/`cp` hiding `~/.ssh` under acceptEdits | Mitigated by `validateQuotedNewline` in `bashSecurity.ts` (~2109+) with `isBashSecurityCheckForMisparsing` early block. |
| `echo $SECRET` as read-only auto-allow | Readonly echo regex rejects `$` in unquoted/double-quoted tokens (`readOnlyValidation.ts`). |
| `-p` / non-interactive skips trust but runs hooks | Documented (`main.tsx` help: only use `-p` in trusted dirs); `shouldSkipHookDueToTrust` intentionally no-ops when non-interactive. |
| FileRead/Grep/Glob path traversal via `..` | `expandPath` + `getPathsForPermissionCheck` / working-dir checks; outside workspace → `ask` in default mode (without Finding 2). |
| WebFetch cross-host open redirect | Cross-host redirects not auto-followed; returned to model for a new permissioned fetch. |
| PowerShell symlink TOCTOU (`New-Item` then `Get-Content`) | Compound link-create guard in `PowerShellTool/modeValidation.ts`. |
| Subprocess env scrub gaps | Scrub only under `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` (GHA); outside that, reading env still needs a non-readonly / approved Bash path — not a standalone HIGH chain without Findings 1–2. |
| Project SessionStart hooks RCE | Intended post-trust execution model (still dangerous, but not a bypass of a dedicated approval gate the way Findings 4–5 are). |
| YAML `parseYaml` prototype pollution | Uses Bun.YAML or `yaml` package `.parse` (not `js-yaml` `load` unsafe schema); no `__proto__` merge sink validated. |
| MCP / XAA OAuth CSRF | Local listeners validate `state`; PKCE used; HTTPS token endpoint enforced in XAA discovery. |
| OAuth `handleManualAuthCodeInput` ignores pasted `state` | Token exchange still uses local PKCE verifier + local state; no complete theft chain without verifier. |
| `CLAUDE_CODE_CUSTOM_OAUTH_URL` open redirect | Allowlisted FedStart bases only (`constants/oauth.ts`). |
| Remote managed settings dangerous apply in non-interactive | Intentional skip of security dialog (`securityCheck.tsx`); enterprise control-plane trust model. |
| Direct-connect `authToken?` optional on client | Server entry generates token; full `server.js` / DangerousBackend not present in recovered tree — incomplete to claim unauthenticated remote control. |
| Hardcoded credential values | Public OAuth `CLIENT_ID` only (`constants/oauth.ts`); no secret values reported. |
