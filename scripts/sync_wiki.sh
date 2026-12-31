#!/bin/sh
# Synchronize docs/model/*.md to https://github.com/kerftools/kerf.wiki.git
# Rewrites all repo-relative links to canonical Wiki page slugs or GitHub blob URLs
# and validates zero broken relative/Wiki links before committing and pushing.
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
WIKI_URL="https://github.com/kerftools/kerf.wiki.git"
BLOB_BASE="https://github.com/kerftools/kerf/blob/main"
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

git clone "$WIKI_URL" "$TMP_DIR/wiki"

rewrite_wiki_links() {
    sed \
        -e 's|(the-model\.md)|(The-Model)|g' \
        -e 's|(verification-boundaries\.md)|(Verification-Boundaries)|g' \
        -e 's|(completeness-basis\.md)|(Completeness-Basis)|g' \
        -e 's|(architecture\.md)|(Architecture)|g' \
        -e "s|(\.\./rfcs/\([^)]*\))|($BLOB_BASE/docs/rfcs/\1)|g" \
        -e "s|(\.\./basis/\([^)]*\))|($BLOB_BASE/docs/basis/\1)|g" \
        -e "s|(\.\./\.\./\([^)]*\))|($BLOB_BASE/\1)|g" \
        "$1" > "$2"
}

rewrite_wiki_links "$REPO_ROOT/docs/model/README.md"                  "$TMP_DIR/wiki/Home.md"
rewrite_wiki_links "$REPO_ROOT/docs/model/the-model.md"               "$TMP_DIR/wiki/The-Model.md"
rewrite_wiki_links "$REPO_ROOT/docs/model/verification-boundaries.md" "$TMP_DIR/wiki/Verification-Boundaries.md"
rewrite_wiki_links "$REPO_ROOT/docs/model/completeness-basis.md"      "$TMP_DIR/wiki/Completeness-Basis.md"
rewrite_wiki_links "$REPO_ROOT/docs/model/architecture.md"            "$TMP_DIR/wiki/Architecture.md"

cat > "$TMP_DIR/wiki/_Sidebar.md" <<'EOF'
### Kerf 1.0 Living Model
* [[Home]]
* [[The Model|The-Model]]
* [[Verification Boundaries|Verification-Boundaries]]
* [[Completeness Basis|Completeness-Basis]]
* [[Architecture]]

### Contracts (`main`)
* [RFC Registry](https://github.com/kerftools/kerf/blob/main/docs/rfcs/README.md)
* [AGENTS.md](https://github.com/kerftools/kerf/blob/main/AGENTS.md)
* [Basis Manifests](https://github.com/kerftools/kerf/tree/main/docs/basis)
EOF

python3 - "$TMP_DIR/wiki" <<'PY'
from pathlib import Path
import re
import sys

wiki_dir = Path(sys.argv[1])
valid_pages = {p.stem for p in wiki_dir.glob("*.md") if not p.name.startswith("_")}
md_link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
wikilink_re = re.compile(r"\[\[(?:[^\]|]+\|)?([^\]]+)\]\]")

for page in sorted(wiki_dir.glob("*.md")):
    text = page.read_text(encoding="utf-8")
    for target in md_link_re.findall(text):
        if target.startswith(("https://", "http://", "#")):
            continue
        assert target in valid_pages, f"Broken markdown link in {page.name}: ({target})"
    for slug in wikilink_re.findall(text):
        assert slug in valid_pages, f"Broken wikilink in {page.name}: [[{slug}]]"
print(f"Verified zero broken links across {len(list(wiki_dir.glob('*.md')))} Wiki markdown files.")
PY

cd "$TMP_DIR/wiki"
git add -A
if ! git diff --cached --quiet; then
    git commit -m "docs(wiki): sync repaired living model pages from kerf main"
    git push origin HEAD
    echo "Wiki synchronized cleanly."
else
    echo "Wiki already up to date."
fi
