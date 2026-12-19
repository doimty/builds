# builds

Public build runners for doimty's private repositories. Public repos get unlimited GitHub-hosted macOS minutes; the sources stay private.

- Each private repo has its own **read-only deploy key**; the private half is stored here as an Actions secret (`<REPO>_DEPLOY_KEY`). No personal token is stored.
- Builds are **manual only** (`workflow_dispatch`). Only collaborators can start them; fork pull requests never see the secrets.
- Logs and artifacts are public: workflows print build output and checksums, never source. Artifacts expire after 14 days; releases are published in each project's own repo.

| Workflow | Repo | Output |
| --- | --- | --- |
| `mise.yml` | doimty/Mise | roothide (arm64e) + rootless (arm64) debs |

Start a build: Actions → choose the workflow → Run workflow → enter the branch, tag or commit.
