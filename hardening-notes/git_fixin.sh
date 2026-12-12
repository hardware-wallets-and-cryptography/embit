#!/usr/bin/env bash
#
# git_fixin: fold the staged changes into an earlier commit, then optionally force-push.
#
# Usage: bash tools/git_fixin.sh <commit>
#
# Steps: checks -> show target -> commit --fixup -> rebase --autosquash -> verify -> push (asks).
# Unstaged changes are kept (rebase --autostash).
set -euo pipefail

die()     { printf 'error: %s\n' "$*" >&2; exit 1; }
confirm() { local a; read -r -p "$1 [y/N] " a; [[ $a == [yY] || $a == [yY][eE][sS] ]]; }
hdr()     { printf '\n== %s\n' "$*"; }

[[ $# -eq 1 ]] || die "usage: git fixin <commit>"
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "not inside a git work tree"

# --- preconditions -------------------------------------------------------------
gitdir=$(git rev-parse --git-dir)
[[ -d $gitdir/rebase-merge || -d $gitdir/rebase-apply ]] && die "a rebase is already in progress"
[[ -f $gitdir/MERGE_HEAD || -f $gitdir/CHERRY_PICK_HEAD ]] && die "a merge or cherry-pick is in progress"

branch=$(git symbolic-ref --quiet --short HEAD) || die "detached HEAD; check out a branch first"
target=$(git rev-parse --verify --quiet "$1^{commit}") || die "not a commit: $1"
short=$(git rev-parse --short "$target")
git merge-base --is-ancestor "$target" HEAD || die "$short is not an ancestor of HEAD"
git diff --cached --quiet && die "nothing staged"

nparents=$(git rev-list --parents -n1 "$target" | awk '{print NF - 1}')
(( nparents <= 1 )) || die "$short is a merge commit"
[[ -z $(git rev-list --merges "$target..HEAD") ]] || die "merge commits between $short and HEAD; rebase would flatten them"

if git log --format=%s "$target..HEAD" | grep -qE '^(fixup|squash|amend)! '; then
  echo "warning: existing fixup!/squash! commits after $short will also be squashed:"
  git log --oneline "$target..HEAD" | grep -E ' (fixup|squash|amend)! ' || true
  confirm "Continue anyway?" || exit 1
fi

# --- show ----------------------------------------------------------------------
hdr "Recent commits on $branch"
git --no-pager log --oneline --decorate -18
hdr "Target commit"
git --no-pager show --stat --format='%h %s%n%an, %ad' "$target"
hdr "Staged changes"
git --no-pager diff --cached --stat

others=$(git branch -r --contains "$target" 2>/dev/null | grep -v -- '->' | sed 's/^ *//' || true)
[[ -n $others ]] && printf '\nnote: %s is already on remote branch(es):\n%s\n' "$short" "$others"

echo
confirm "Fold staged changes into $short?" || exit 1

# --- fixup + autosquash ----------------------------------------------------------
old_head=$(git rev-parse HEAD)
depth=$(git rev-list --count "$target..HEAD")    # target's distance from HEAD; unchanged after squash

git commit --fixup="$target"
fixup_sha=$(git rev-parse HEAD)
expected_tree=$(git rev-parse 'HEAD^{tree}')

if git rev-parse --verify --quiet "$target^" >/dev/null; then base=("$target^"); else base=(--root); fi

if ! GIT_SEQUENCE_EDITOR=true git rebase -i --autosquash --autostash "${base[@]}"; then
  cat >&2 <<EOF

error: rebase stopped (likely a conflict).
  Resolve:  fix files, git add <files>, git rebase --continue
  Abort:    git rebase --abort && git reset --soft HEAD~1   # back to start, changes staged again
  Original HEAD: $old_head
EOF
  exit 1
fi

# --- verify --------------------------------------------------------------------
new_target=$(git rev-parse "HEAD~$depth")
hdr "Rewritten commit (was $short)"
git --no-pager show --stat --format='%h %s' "$new_target"

if [[ $(git rev-parse 'HEAD^{tree}') != "$expected_tree" ]]; then
  echo "warning: final tree differs from the expected result. Inspect before pushing."
  echo "  Undo: git reset --hard $old_head && git cherry-pick -n $fixup_sha"
  exit 1
fi
echo "OK: final tree matches. Undo: git reset --hard $old_head && git cherry-pick -n $fixup_sha"

# --- push ----------------------------------------------------------------------
remote=$(git config "branch.$branch.remote" || true)
merge=$(git config "branch.$branch.merge" || true)
if [[ -z $remote || -z $merge ]]; then
  echo "No upstream for $branch; not pushing."
  exit 0
fi
rbranch=${merge#refs/heads/}

echo
if confirm "Force-push $branch to $remote/$rbranch (--force-with-lease)?"; then
  git push --force-with-lease "$remote" "HEAD:refs/heads/$rbranch"
else
  echo "Not pushed. Later: git push --force-with-lease $remote HEAD:$rbranch"
fi
