#!/bin/sh
# Publish static assets from the approved marketing branch. No repository code is executed.
set -eu
umask 022
root=/var/www/novrsoc-marketing
mkdir -p "$root/releases"
exec 9>"$root/.publish.lock"
flock -n 9 || exit 0
repo="$root/source.git"
if [ ! -d "$repo" ]; then git init --bare "$repo" >/dev/null; fi
git -C "$repo" fetch --no-tags --depth=1 https://github.com/novrGitLab/novrsocwebsite.git refs/heads/main
rev=$(git -C "$repo" rev-parse --verify 'FETCH_HEAD^{commit}')
if [ "$(readlink "$root/current" || true)" = "$root/releases/$rev" ]; then exit 0; fi
stage=$(mktemp -d "$root/releases/.staging.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
# Keep the document root free of repository metadata, build scripts, templates and symbolic links.
git -C "$repo" ls-tree -r "$rev" | awk -F '\t' '$1 ~ /^100(644|755) blob / && ($2 ~ /^[a-zA-Z0-9_-]+\.html$/ || $2 ~ /^assets\/[a-zA-Z0-9_./@ -]+$/ || $2 ~ /^(robots\.txt|sitemap\.xml|site\.webmanifest)$/) { print $2 }' > "$stage/.files"
while IFS= read -r path; do
    mkdir -p -- "$stage/$(dirname -- "$path")"
    git -C "$repo" cat-file blob "$rev:$path" > "$stage/$path"
done < "$stage/.files"
rm -- "$stage/.files"
test -s "$stage/index.html"
test -d "$stage/assets"
grep -Fq 'https://novrsoc.com/login' "$stage/index.html"
chmod 0755 "$stage"
if [ ! -d "$root/releases/$rev" ]; then mv -T -- "$stage" "$root/releases/$rev"; fi
ln -s "$root/releases/$rev" "$root/.next-current-$$"
mv -Tf -- "$root/.next-current-$$" "$root/current"
printf 'Published marketing revision %s\n' "$rev"
