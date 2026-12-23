---
name: release-bugfix
description: Use when the user asks to cut a bugfix release or tag a patch version. Ensures changes are committed and pushed on a feature or bugfix/patch branch, bumps the patch version, then enforces the order branch → docs → merge into development → MR to main → green pipelines → explicit confirmation → tag and release with complete notes. Every release must have full release notes; the body is verified after the pipeline publishes.
---

# Bugfix release flow

Run the steps in order. Never reorder, never skip a gate. Step 5 is mandatory even if the user already said "cut the release" earlier. Code review is done manually by the user, not part of this skill.

## 0. Branch & Version

First check the current branch (`git branch --show-current`). Never commit directly on `development` or `main`. If you are on `development`, `main`, or a detached HEAD, create and switch to the most appropriate branch for the changes made (`feat/<name>` for features, `fix/<name>` or `bugfix/<name>` for patches/bugfixes) before committing.

This is a bugfix release: bump the patch component (X.Y.Z → X.Y.(Z+1)). Propose the next version and confirm it with the user before editing. Bump `package.json` and `package-lock.json` via `npm version --no-git-tag-version X.Y.(Z+1)`, and verify with `node -p "require('./package.json').version"`.

## 1. Docs

Update `README.md`, `documentation/`, and `specs/` to match the changes (behavior fixes, config schema, platform notes). Commit all changes (code, version bump, and docs) on that feature or bugfix/patch branch and push it (`git push -u origin <branch>`).

## 2. Merge into development

Merge the pushed feature or bugfix/patch branch into `development`. If `main` has diverged, merge `origin/main` into `development`, resolve, and run the full gates (`npm run lint:check && npm run typecheck && npm run build && npm test`) before pushing `development`. After the merge, remove the feature/bugfix/patch branch locally and on origin (`git branch -d <branch> && git push origin --delete <branch>`) — the work lives on in `development`.

## 3. MR to main

Open a PR `development` → `main` with the release notes in the body. Wait until all PR checks are green (`gh pr checks`).

## 4. Merge the MR, wait for main

Merge the PR once green, then wait for the `main` `Tests` pipeline (`integration-tests.yml`, push event): `gh run list --workflow integration-tests.yml --branch main --limit 1`.

## 5. Confirm (mandatory)

Ask the user explicitly (using your question tool if available): release vX.Y.Z now? A previous "cut the release" message does NOT count — ask again here. Never tag or release without an explicit yes.

## 6. Tag and release

Tag the `main` tip, not `development`: `git tag vX.Y.Z && git push origin vX.Y.Z`. Create the GitHub release right after (`gh release create vX.Y.Z --title vX.Y.Z --notes-file <notes>`), which triggers `release.yml` (`release: [published]`) to wait for green tests on that commit, build `apply-seccomp` (`x64`/`arm64`), verify the tag is on `main` and matches `package.json`, pack and verify the tarball, and publish `@bramvanoploo/sandbox-runtime` to npm with provenance. Every release must carry complete release notes — summarize what changed (`git log <prev-tag>..<tag>`), never ship an empty body. Watch it finish with `gh run watch`, then verify the body survived: `gh release view vX.Y.Z --json body --jq .body` — if empty, restore with `gh release edit vX.Y.Z --notes-file <notes>`. Remind the user if downstream `sandbox-it` needs its pinned runtime version updated.

## Common mistakes

- Committing directly to `development` or `main` instead of committing and pushing on a feature or bugfix/patch branch first.
- Tagging `development` before the MR merge — `release.yml` enforces that the tag is an ancestor of `origin/main`.
- Releasing without the step-5 confirmation question.
- Bumping without confirming the version number with the user.
- Shipping a release with an empty body — verify the notes after the pipeline finishes and restore them if empty.
- Forgetting that `release.yml` triggers on `release: [published]`, not on a tag push alone.
