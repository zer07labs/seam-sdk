#!/bin/sh
# Get one seam-verify program, compare its SHA-256 and run it on a good and on a changed example:
#   try_verify_program.sh FROM FILE CERTIFICATE
# FROM is a folder or an https address; the download uses no sign-in. Plain sh, for images with nothing else.
set -eu
FROM=$1 FILE=$2 CERT=$3
# The issuer is written here and not read from the example: trust never comes from the file being checked.
ISSUER=aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw
WORK=$(mktemp -d)

for NAME in "$FILE" "$FILE.sha256"; do
  case $FROM in
    https://*)
      if command -v curl > /dev/null; then
        curl -fsSL -o "$WORK/$NAME" "$FROM/$NAME"
      else
        wget -q -O "$WORK/$NAME" "$FROM/$NAME"
      fi
      ;;
    *) cp "$FROM/$NAME" "$WORK/$NAME" ;;
  esac
done
sed 's/dec:def/dec:xyz/' "$CERT" > "$WORK/changed.json"
if cmp -s "$CERT" "$WORK/changed.json"; then
  echo "::error::the changed example is the same as the good one"
  exit 1
fi

cd "$WORK"
if command -v sha256sum > /dev/null; then sha256sum -c "$FILE.sha256"; else shasum -a 256 -c "$FILE.sha256"; fi
chmod +x "$FILE"

expect() {
  CODE=0
  "./$FILE" erasure-cert "$2" --issuer "$ISSUER" || CODE=$?
  if [ "$CODE" -ne "$1" ]; then
    echo "::error::$FILE: exit $CODE for $2, expected $1"
    exit 1
  fi
}
expect 0 "$OLDPWD/$CERT"
expect 2 changed.json
echo "$FILE: the good example passes (0), the changed one fails (2)"
