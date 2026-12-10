from __future__ import annotations

from typing import Dict

class Rule:
    __slots__ = ("id", "platform", "severity", "title", "cwe", "cicd", "mitre",
                 "description", "fix")

    def __init__(self, rid: str, platform: str, severity: str, title: str, cwe: str,
                 cicd: str, mitre: str, description: str, fix: str) -> None:
        self.id = rid
        self.platform = platform
        self.severity = severity
        self.title = title
        self.cwe = cwe
        self.cicd = cicd
        self.mitre = mitre
        self.description = description
        self.fix = fix

    def as_dict(self) -> Dict[str, str]:
        return {k: getattr(self, k) for k in self.__slots__}


RULES: Dict[str, Rule] = {}


def _r(rid: str, platform: str, severity: str, title: str, cwe: str, cicd: str,
       mitre: str, description: str, fix: str) -> None:
    RULES[rid] = Rule(rid, platform, severity, title, cwe, cicd, mitre, description, fix)


_r("GEN-001", "any", "high", "Remote script piped into a shell (curl | bash)", "CWE-494", "CICD-SEC-3", "T1105",
   "A script is downloaded and executed in one step without integrity verification. A compromised or spoofed host "
   "gets arbitrary code execution inside the pipeline, with every secret the job can see.",
   "Download to a file, verify a pinned SHA-256 checksum or signature, then execute; better, vendor the script or "
   "use a pinned package.")


_r("GEN-002", "any", "critical", "Hardcoded credential in pipeline definition", "CWE-798", "CICD-SEC-6", "T1552.001",
   "A literal token, key or password is committed into the pipeline file. Anyone with read access to the "
   "repository (or its forks and history) obtains it.",
   "Revoke and rotate the credential, then reference it from the platform's secret store (secrets.*, "
   "masked+protected variables, secured variables, from_secret).")


_r("GEN-003", "any", "high", "Password passed on the command line", "CWE-214", "CICD-SEC-6", "T1552.001",
   "Credentials passed as CLI arguments (docker login -p, --password=, sshpass -p, mysql -p<pw>) appear in process"
   " listings and are often echoed into job logs.",
   "Use --password-stdin, credential helpers, or environment variables populated from the secret store.")


_r("GEN-004", "any", "medium", "TLS certificate verification disabled", "CWE-295", "CICD-SEC-7", "T1557",
   "curl -k, wget --no-check-certificate, git http.sslVerify=false, pip --trusted-host, npm strict-ssl=false and "
   "similar flags allow a network attacker to substitute dependencies or steal credentials.",
   "Remove the bypass and install the correct CA bundle on the runner instead.")


_r("GEN-005", "any", "low", "Shell xtrace (set -x) enabled", "CWE-532", "CICD-SEC-10", "T1552.001",
   "Shell tracing prints every expanded command, including secrets that masking may miss (base64-encoded, split, "
   "or derived values).",
   "Remove set -x, or scope it with set +x around any command that touches secrets.")


_r("GEN-006", "any", "medium", "Full environment dumped to the job log", "CWE-532", "CICD-SEC-6", "T1552.001",
   "env / printenv / export -p / set print every variable, including injected secrets and tokens. Masking is best-"
   "effort and logs are frequently widely readable.",
   "Print only the specific non-sensitive variables needed for debugging.")


_r("GEN-007", "any", "medium", "Dependency or tool fetched over plain HTTP", "CWE-319", "CICD-SEC-3", "T1557",
   "Fetching code or binaries over http:// lets any on-path attacker inject content that is then executed in the "
   "pipeline.",
   "Use https:// and verify checksums or signatures of the downloaded artefact.")


_r("GEN-008", "any", "high", "Privileged container / Docker socket exposure in script",
   "CWE-250", "CICD-SEC-7", "T1611",
   "docker run --privileged or mounting /var/run/docker.sock gives the build root on the runner host, enabling "
   "persistence across jobs and theft of other jobs' secrets.",
   "Use rootless builders (BuildKit rootless, kaniko, buildah) and never mount the host Docker socket into build "
   "containers.")


_r("GHA-001", "github", "critical", "Pwn request: pull_request_target checks out untrusted PR code",
   "CWE-829", "CICD-SEC-4", "T1195.002",
   "The workflow runs on pull_request_target (base-repo context, secrets and a write token) and checks out the PR "
   "head. Any build/test step then runs attacker code with those privileges.",
   "Use the pull_request trigger for untrusted code, or split into an unprivileged pull_request workflow plus a "
   "workflow_run consumer that never executes PR code.")


_r("GHA-002", "github", "medium", "pull_request_target trigger in use", "CWE-269", "CICD-SEC-4", "T1195.002",
   "pull_request_target runs with base-repository privileges for PRs from forks. It is only safe if no untrusted "
   "content is ever executed or interpolated.",
   "Prefer pull_request. If pull_request_target is required, keep permissions read-only and never check out or "
   "evaluate PR-controlled data.")


_r("GHA-003", "github", "high", "workflow_run consumes artifacts from an untrusted run",
   "CWE-345", "CICD-SEC-9", "T1565.001",
   "A workflow_run-triggered workflow (privileged) downloads artifacts produced by a workflow that may have run on"
   " fork PR code. Poisoned artifacts can lead to code execution or tampered releases.",
   "Treat artifacts as untrusted data: extract to a temp dir, validate content strictly, never execute it, and "
   "check github.event.workflow_run.head_repository.")


_r("GHA-004", "github", "critical", "Script injection: untrusted context expanded in run:",
   "CWE-94", "CICD-SEC-4", "T1059.004",
   "Attacker-controlled values (issue/PR titles, bodies, comments, branch names, commit messages) are interpolated"
   " with ${{ }} directly into a shell script before it runs, enabling arbitrary command execution.",
   "Pass the value through an environment variable (env: TITLE: ${{ ... }}) and reference it as \"$TITLE\" in the "
   "script.")


_r("GHA-005", "github", "high", "Script injection into actions/github-script", "CWE-94", "CICD-SEC-4", "T1059.004",
   "Untrusted context is interpolated into the JavaScript passed to actions/github-script, giving JS code "
   "execution with the workflow token.",
   "Pass the value via env: and read it with process.env.NAME inside the script.")


_r("GHA-006", "github", "high", "permissions: write-all granted", "CWE-250", "CICD-SEC-5", "T1528",
   "write-all hands the GITHUB_TOKEN write access to every scope; any compromised step can push code, publish "
   "releases or alter workflows.",
   "Set top-level permissions: contents: read (or {}) and grant scopes per job.")


_r("GHA-007", "github", "medium", "No explicit permissions (token defaults apply)", "CWE-276", "CICD-SEC-5", "T1528",
   "Neither the workflow nor its jobs declare permissions, so GITHUB_TOKEN gets the repository/org default, which "
   "is read-write on many older repositories.",
   "Add a top-level permissions: block with least privilege (e.g. contents: read).")


_r("GHA-008", "github", "medium", "Write-scoped token on an untrusted trigger", "CWE-269", "CICD-SEC-5", "T1528",
   "Write permissions are granted on a workflow reachable by untrusted actors (pull_request_target, issue_comment,"
   " issues, workflow_run, discussion).",
   "Grant write scopes only to the specific job that needs them, behind an actor or author_association check.")


_r("GHA-009", "github", "medium", "Action not pinned to a full commit SHA", "CWE-829", "CICD-SEC-3", "T1195.002",
   "Tags are mutable; the owner (or an attacker who compromises them) can repoint a tag to malicious code, as in "
   "the tj-actions/changed-files incident.",
   "Pin to the 40-char commit SHA and keep the version in a comment (uses: owner/repo@<sha> # v4.1.1). Use "
   "Dependabot to update.")


_r("GHA-010", "github", "high", "Action referenced by branch or without a ref", "CWE-829", "CICD-SEC-3", "T1195.002",
   "Referencing @main/@master or no ref executes whatever is pushed to that branch next.",
   "Pin to a full commit SHA.")


_r("GHA-011", "github", "medium", "Container image not pinned by digest", "CWE-829", "CICD-SEC-3", "T1195.002",
   "docker:// steps, job containers or services use a mutable tag (or :latest).",
   "Reference images by @sha256:<digest>.")


_r("GHA-012", "github", "high", "Self-hosted runner reachable from public PR triggers",
   "CWE-668", "CICD-SEC-7", "T1611",
   "Fork PRs can run arbitrary code on self-hosted runners, which are usually persistent and network-privileged.",
   "Use GitHub-hosted or ephemeral, isolated runners for PR workflows; require approval for fork PRs.")


_r("GHA-013", "github", "low", "actions/checkout persists GITHUB_TOKEN in .git/config",
   "CWE-522", "CICD-SEC-6", "T1528",
   "By default checkout writes the token into .git/config where later steps, artifacts or caches can expose it "
   "(ArtiPACKED).",
   "Set with: persist-credentials: false unless a later step must push.")


_r("GHA-014", "github", "high", "Secret echoed or written to output", "CWE-532", "CICD-SEC-6", "T1552.001",
   "A secret is printed with echo/printf or written to a file/output; masking does not cover transformed values "
   "and artifacts are not masked at all.",
   "Never print secrets; pass them via env to the tool that needs them.")


_r("GHA-015", "github", "medium", "secrets: inherit passed to reusable workflow", "CWE-269", "CICD-SEC-6", "T1528",
   "All repository/org secrets are passed to the called workflow, violating least privilege; a compromise of the "
   "callee leaks every secret.",
   "Pass only the named secrets the reusable workflow needs.")


_r("GHA-016", "github", "high", "ACTIONS_ALLOW_UNSECURE_COMMANDS enabled", "CWE-77", "CICD-SEC-7", "T1059.004",
   "Re-enables deprecated ::set-env / ::add-path workflow commands that any log output (including untrusted data) "
   "can trigger to inject environment variables.",
   "Remove the variable and use $GITHUB_ENV / $GITHUB_PATH files.")


_r("GHA-017", "github", "critical", "Untrusted data written to GITHUB_ENV / GITHUB_PATH",
   "CWE-94", "CICD-SEC-4", "T1059.004",
   "Writing attacker-controlled data into $GITHUB_ENV lets an attacker set LD_PRELOAD, NODE_OPTIONS, BASH_ENV etc."
   " for all following steps (code execution).",
   "Never write untrusted values to GITHUB_ENV/GITHUB_PATH; validate against a strict allow-list or use step "
   "outputs consumed via env.")


_r("GHA-018", "github", "medium", "Deprecated workflow command (::set-output / ::save-state)",
   "CWE-77", "CICD-SEC-7", "T1059.004",
   "Stdout-parsed workflow commands can be spoofed by any process that prints untrusted text.",
   "Write to $GITHUB_OUTPUT / $GITHUB_STATE instead.")


_r("GHA-019", "github", "medium", "Cache used in a privileged untrusted-trigger workflow",
   "CWE-349", "CICD-SEC-9", "T1565.001",
   "Caches are shared across trust boundaries; a privileged workflow restoring/saving cache after handling PR data"
   " enables cache poisoning of release builds.",
   "Do not use caches in pull_request_target / workflow_run workflows that publish, or key them so they cannot be "
   "written by untrusted runs.")


_r("GHA-020", "github", "medium", "Artifact uploads the whole workspace", "CWE-538", "CICD-SEC-6", "T1552.001",
   "Uploading '.' includes .git/config (persisted token), .env files and build secrets.",
   "Upload only explicit build output paths.")


_r("GHA-021", "github", "high", "issue_comment / issues workflow runs PR code without authorization",
   "CWE-862", "CICD-SEC-1", "T1195.002",
   "A comment-triggered workflow checks out PR code without checking author_association, so any GitHub user can "
   "trigger privileged execution.",
   "Gate the job with if: contains(fromJSON('[\"OWNER\",\"MEMBER\",\"COLLABORATOR\"]'), "
   "github.event.comment.author_association).")


_r("GHA-022", "github", "high", "Second-order injection via tainted step/job output or env",
   "CWE-94", "CICD-SEC-4", "T1059.004",
   "A value derived from untrusted input (step output, job output or env var) is re-interpolated with ${{ }} into "
   "a shell script.",
   "Reference the value through an environment variable instead of ${{ }}.")


_r("GHA-023", "github", "high", "Known-compromised action referenced without SHA pin",
   "CWE-506", "CICD-SEC-3", "T1195.002",
   "The action had a publicly reported supply-chain compromise in which tags were repointed to credential-stealing"
   " code.",
   "Pin to an audited commit SHA or replace the action.")


_r("GHA-024", "github", "medium", "workflow_dispatch / workflow_call input expanded in run:",
   "CWE-78", "CICD-SEC-4", "T1059.004",
   "Inputs are supplied by whoever triggers the workflow and are interpolated before the shell parses the script.",
   "Pass inputs via env: and quote them in the script.")


_r("GHA-025", "github", "critical", "workflow_run checks out the triggering run's head",
   "CWE-829", "CICD-SEC-4", "T1195.002",
   "Checking out github.event.workflow_run.head_sha/head_branch in a privileged workflow_run job executes fork "
   "code with secrets.",
   "Never check out or build the triggering head in a workflow_run workflow.")


_r("GHA-026", "github", "low", "Job without timeout-minutes", "CWE-400", "CICD-SEC-7", "T1562.008",
   "Default timeout is 6 hours; hung or abused jobs (e.g. crypto-mining from PRs) burn runner capacity.",
   "Set timeout-minutes on every job.")


_r("GHA-027", "github", "medium", "Secrets used in a job that checks out fork code on pull_request",
   "CWE-200", "CICD-SEC-6", "T1552.001",
   "A job referencing secrets runs on pull_request; if fork secrets are enabled or the job runs for internal "
   "branches, PR code executes beside the secrets.",
   "Keep secrets out of jobs that build PR code.")


_r("GHA-028", "github", "medium", "Unpinned reusable workflow", "CWE-829", "CICD-SEC-3", "T1195.002",
   "A reusable workflow from another repository is referenced by tag/branch.",
   "Pin reusable workflows to a commit SHA.")


_r("GL-001", "gitlab", "high", "Secret-like variable defined inline", "CWE-798", "CICD-SEC-6", "T1552.001",
   "A variable named like a credential has a literal value in .gitlab-ci.yml instead of a masked, protected CI/CD "
   "variable.",
   "Move it to Settings → CI/CD → Variables (Masked + Protected) or an external vault.")


_r("GL-002", "gitlab", "high", "include: remote over plain HTTP", "CWE-829", "CICD-SEC-3", "T1195.002",
   "Pipeline configuration fetched over http:// can be replaced on-path, injecting jobs.",
   "Use project includes pinned to a ref or https with integrity:.")


_r("GL-003", "gitlab", "medium", "include: remote without integrity check", "CWE-494", "CICD-SEC-8", "T1195.002",
   "Remote YAML is fetched at pipeline creation; the remote owner can change it.",
   "Add integrity: sha256-... or vendor the template into a pinned project include.")


_r("GL-004", "gitlab", "low", "include: project/component not pinned to a fixed ref",
   "CWE-829", "CICD-SEC-3", "T1195.002",
   "Included projects or components are referenced by branch or not pinned.",
   "Pin ref: to a tag or commit SHA.")


_r("GL-005", "gitlab", "medium", "Image uses :latest or no tag", "CWE-829", "CICD-SEC-3", "T1195.002",
   "Mutable image references make builds non-reproducible and allow upstream takeover.",
   "Pin images to a version tag and preferably @sha256 digest.")


_r("GL-006", "gitlab", "medium", "Docker-in-Docker service (privileged runner required)",
   "CWE-250", "CICD-SEC-7", "T1611",
   "docker:dind requires privileged runners; any job on that runner can escape to the host.",
   "Use kaniko/buildah or a dedicated, isolated runner for dind jobs.")


_r("GL-007", "gitlab", "high", "dind with TLS disabled (DOCKER_TLS_CERTDIR empty)", "CWE-319", "CICD-SEC-7", "T1611",
   "Disables TLS for the Docker daemon so any container on the network can drive it.",
   "Keep DOCKER_TLS_CERTDIR: \"/certs\".")


_r("GL-008", "gitlab", "high", "Deploy job not restricted to protected refs", "CWE-284", "CICD-SEC-1", "T1078.004",
   "A deploy/release/production job has no rules/only restricting it to protected branches or tags, so any branch "
   "push can deploy.",
   "Add rules: - if: $CI_COMMIT_REF_PROTECTED == \"true\" (and environment protection).")


_r("GL-009", "gitlab", "critical", "Deploy job can run for merge requests (incl. forks)",
   "CWE-284", "CICD-SEC-4", "T1195.002",
   "rules allow merge_request_event (or fork source projects) for a deploy job, so MR authors can execute deploy "
   "logic with deploy credentials.",
   "Never run deploy jobs for merge_request_event; restrict to protected default branch.")


_r("GL-010", "gitlab", "high", "CI_JOB_TOKEN exposed or sent to external host", "CWE-522", "CICD-SEC-6", "T1528",
   "CI_JOB_TOKEN is echoed, written to disk/artifacts or sent to a host other than the GitLab instance.",
   "Use CI_JOB_TOKEN only against $CI_SERVER_URL / $CI_API_V4_URL and never print it.")


_r("GL-011", "gitlab", "medium", "Untrusted MR/commit variable evaluated by shell",
   "CWE-78", "CICD-SEC-4", "T1059.004",
   "CI_MERGE_REQUEST_TITLE / CI_COMMIT_MESSAGE / branch names are attacker-controlled; used in eval, sh -c or "
   "unquoted they enable command injection.",
   "Always double-quote such variables and never pass them to eval/sh -c.")


_r("GL-012", "gitlab", "high", "CI_DEBUG_TRACE enabled", "CWE-532", "CICD-SEC-10", "T1552.001",
   "Debug trace prints all variables, including masked secrets, into job logs.",
   "Remove CI_DEBUG_TRACE / CI_DEBUG_SERVICES from committed configuration.")


_r("GL-013", "gitlab", "medium", "Sensitive files published as artifacts", "CWE-538", "CICD-SEC-6", "T1552.001",
   "artifacts:paths include .env, keys, kubeconfig, .git or untracked files.",
   "Publish only build output; use artifacts:exclude for sensitive files.")


_r("GL-014", "gitlab", "low", "Security scan job allowed to fail", "CWE-1068", "CICD-SEC-10", "T1562.008",
   "allow_failure: true on SAST / dependency / secret-detection jobs hides findings.",
   "Make security gates blocking for protected branches.")


_r("GL-015", "gitlab", "medium", "GIT_SSL_NO_VERIFY enabled", "CWE-295", "CICD-SEC-7", "T1557",
   "Git clones over TLS without certificate verification.",
   "Remove GIT_SSL_NO_VERIFY and configure CA certificates on the runner.")


_r("BB-001", "bitbucket", "high", "Privileged Docker service/step", "CWE-250", "CICD-SEC-7", "T1611",
   "privileged: true on a service or self-hosted step lets the build control the host.",
   "Remove privileged mode; use the built-in docker service or rootless builders.")


_r("BB-002", "bitbucket", "high", "Secret-like variable defined inline", "CWE-798", "CICD-SEC-6", "T1552.001",
   "Credential-named variables/pipe parameters have literal values.",
   "Use Secured repository/deployment variables ($VAR).")


_r("BB-003", "bitbucket", "medium", "Image or pipe not pinned", "CWE-829", "CICD-SEC-3", "T1195.002",
   "Build image or pipe uses :latest / no version.",
   "Pin images by digest and pipes by exact version.")


_r("BB-004", "bitbucket", "medium", "Untrusted branch/PR variable evaluated by shell",
   "CWE-78", "CICD-SEC-4", "T1059.004",
   "BITBUCKET_BRANCH / BITBUCKET_TAG / PR variables are attacker-controlled.",
   "Quote them and never pass them to eval / sh -c.")


_r("BB-005", "bitbucket", "high", "Deployment step in pull-request pipeline", "CWE-284", "CICD-SEC-1", "T1078.004",
   "A step with deployment: runs in pull-requests pipelines, exposing deployment variables to PR code.",
   "Deploy only from branches: pipelines for protected branches.")


_r("BB-006", "bitbucket", "high", "Self-hosted runner used by pull-request pipeline",
   "CWE-668", "CICD-SEC-7", "T1611",
   "PR code from any contributor executes on a self-hosted runner.",
   "Use cloud runners for PR pipelines or isolate self-hosted runners.")


_r("BB-007", "bitbucket", "low", "Production deployment without manual trigger", "CWE-284", "CICD-SEC-1", "T1078.004",
   "Production deployments run automatically without trigger: manual.",
   "Add trigger: manual and deployment permissions for production.")


_r("AZ-001", "azure", "high", "Secret-like variable defined inline", "CWE-798", "CICD-SEC-6", "T1552.001",
   "Credential-named pipeline variables have literal values in YAML.",
   "Use secret variables, variable groups linked to Key Vault, or secure files.")


_r("AZ-002", "azure", "high", "Script injection via $(macro) of untrusted variable",
   "CWE-94", "CICD-SEC-4", "T1059.004",
   "$(Build.SourceBranch), $(System.PullRequest.*), $(Build.SourceVersionMessage) are expanded textually before "
   "the script runs.",
   "Map the value via env: and reference $VAR / $env:VAR in quotes.")


_r("AZ-003", "azure", "medium", "Container image not pinned", "CWE-829", "CICD-SEC-3", "T1195.002",
   "container:/resources containers use :latest or no tag/digest.",
   "Pin images by digest.")


_r("AZ-004", "azure", "medium", "External template repository not pinned", "CWE-829", "CICD-SEC-3", "T1195.002",
   "resources.repositories without ref: or with a branch ref pull mutable templates.",
   "Pin ref: refs/tags/<tag> or a commit and use required-template checks.")


_r("AZ-005", "azure", "medium", "checkout persistCredentials: true", "CWE-522", "CICD-SEC-6", "T1528",
   "The OAuth token is persisted into .git/config for the rest of the job.",
   "Remove persistCredentials unless pushing is required.")


_r("AZ-006", "azure", "high", "Self-hosted pool on PR-triggered pipeline", "CWE-668", "CICD-SEC-7", "T1611",
   "PR validation builds run on a self-hosted agent pool.",
   "Use Microsoft-hosted agents for PRs or require comment approval for forks.")


_r("AZ-007", "azure", "medium", "system.debug enabled", "CWE-532", "CICD-SEC-10", "T1552.001",
   "Debug logging prints verbose internals and may expose secrets.",
   "Do not commit system.debug: true.")


_r("AZ-008", "azure", "high", "##vso[task.setvariable] with untrusted input", "CWE-94", "CICD-SEC-4", "T1059.004",
   "Logging commands fed by untrusted data can set arbitrary variables for later tasks.",
   "Validate input and use isOutput/readonly variables; never echo untrusted data.")


_r("DR-001", "drone", "high", "Privileged step", "CWE-250", "CICD-SEC-7", "T1611",
   "privileged: true gives the step root on the runner host.",
   "Remove privileged; use plugins/kaniko for image builds.")


_r("DR-002", "drone", "medium", "Image not pinned", "CWE-829", "CICD-SEC-3", "T1195.002",
   "Step/service images use :latest or no tag.",
   "Pin images by digest.")


_r("DR-003", "drone", "high", "Secret-like environment/setting defined inline", "CWE-798", "CICD-SEC-6", "T1552.001",
   "Credential-named environment or plugin settings hold literal values instead of from_secret.",
   "Use from_secret: name.")


_r("DR-004", "drone", "critical", "Host Docker socket / host path mounted", "CWE-668", "CICD-SEC-7", "T1611",
   "A host volume such as /var/run/docker.sock is mounted into a step.",
   "Do not mount host paths; use isolated build tooling.")


_r("DR-005", "drone", "high", "Untrusted variable substituted into commands", "CWE-94", "CICD-SEC-4", "T1059.004",
   "Drone substitutes ${DRONE_COMMIT_MESSAGE}, ${DRONE_PULL_REQUEST_TITLE}, ${DRONE_BRANCH}... textually before "
   "the shell runs.",
   "Use $$VAR (escaped) so the shell expands it, and quote it.")


_r("DR-006", "drone", "high", "Secrets exposed to pull_request events", "CWE-284", "CICD-SEC-1", "T1552.001",
   "A step using from_secret can run on pull_request events.",
   "Add when: event: exclude: [pull_request] (or restrict to push/tag/promote).")


GHA_COMPROMISED = {
    "tj-actions/changed-files", "tj-actions/verify-changed-files",
    "reviewdog/action-setup", "reviewdog/action-shellcheck",
    "reviewdog/action-composite-template", "reviewdog/action-staticcheck",
    "reviewdog/action-ast-grep", "reviewdog/action-typos",
}
