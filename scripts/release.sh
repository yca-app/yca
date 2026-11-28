#!/bin/sh
# Builds what a release hands out: the app with the `yca` command, the
# licence and the third-party notices inside it, signed, notarised and
# packed into a disk image. RELEASING.md says what has to be in place and
# what comes before and after.
#
#   scripts/release.sh             the release: Macs with Apple silicon,
#                                  signed
#   scripts/release.sh --unsigned  for trying it out: this Mac, no
#                                  signature, no disk image
#
# The work is done in two steps, and each can be run alone:
#
#   scripts/release.sh --build     builds the programs and writes the
#                                  notices, and leaves them in
#                                  target/release-built
#   scripts/release.sh --finish    puts the app together from what is in
#                                  target/release-built, signs it, has it
#                                  notarised and packs it
#
# The first step runs code from everything the app is built from: the
# build scripts of its Rust packages, and what builds the window. It needs
# no secret and is given none. The second step takes the secrets, and for
# that reason builds nothing and starts none of the programs the first
# step built. The release workflow on GitHub runs the two on separate
# machines, so that nothing that runs during the build is ever on a
# machine that holds a secret. A Mac that runs both has everything on one
# disk; there the first step is only kept from finding the secrets in its
# environment.
#
# The files of the release end up in target/release-files, under the names
# they have on GitHub, and the text that goes with them in
# target/release-parts/release-notes.md, both only once every check has
# passed: a run that stops on the way leaves neither. Among the files is
# what the release before needs to update itself to this one: the app in
# an archive, the signature of that archive, and latest.json, which says
# where they are.
#
# A release carries no code for Intel. On a Mac with Apple silicon such
# code would run through Rosetta, which macOS 27 warns about and macOS 28
# no longer offers, and a program running through Rosetta that starts the
# `yca` command would get it.
#
# The signing identity, the notarisation credentials and the key that
# updates are signed with come from the environment, where whoever runs
# this put them. Nothing here reads or stores a secret.

set -eu
cd "$(dirname "$0")/.."
root=$(pwd)

usage() {
    echo "usage: scripts/release.sh [--unsigned] [--build | --finish]" >&2
    exit 2
}

signed=yes
steps=both
for argument in "$@"; do
    case "$argument" in
    --unsigned) signed=no ;;
    --build | --finish)
        [ "$steps" = both ] || usage
        steps=${argument#--}
        ;;
    *) usage ;;
    esac
done

fail() {
    echo "release: $*" >&2
    exit 1
}

# Apple is asked to notarise with a key for App Store Connect, and in no
# other way. An Apple ID would come with an app-specific password, which
# is handed to notarytool on its command line, where other programs can
# read it while it runs. The bundler takes that way before the key when it
# finds an Apple ID and its password in its environment, so they are not
# left there.
unset APPLE_ID APPLE_PASSWORD APPLE_TEAM_ID

# One version, written in two places and described in the changelog; a
# release is not built until they agree. And where the project lives, which
# is where its releases are, and so where an installed app looks for the
# next one.
about=$(cargo metadata --no-deps --format-version 1 --locked |
    node -e 'const all = JSON.parse(require("fs").readFileSync(0, "utf8")).packages;
             const app = all.find((each) => each.name === "yca-app");
             console.log(app.version, app.repository)')
version=${about%% *}
repository=${about#* }

if [ "$signed" = yes ]; then
    target="aarch64-apple-darwin"
    bundles=app,dmg
else
    target=$(rustc --print host-tuple)
    bundles=app
fi

# The app's own program, where it is built and where the bundler looks
# for it; what the first step leaves for the second; and the rest.
program="$root/target/$target/release/yca-app"
built="$root/target/release-built"
parts="$root/target/release-parts"
out="$root/target/$target/release/bundle"
files="$root/target/release-files"

# A run that does not get to the end leaves no release behind: the files
# of an earlier run go before anything is checked, and those of this run
# are put in place only once every check has passed.
if [ "$signed" = yes ]; then
    rm -rf "$files" "$parts/release-notes.md"
fi

# The name of the app, which the bundler gives to what it makes of it.
product=$(node -p 'require("./app/src-tauri/tauri.conf.json").productName')

# The bundler is the Tauri CLI. The second step starts it as it is, and
# not through npm: npm puts the commands of every package that is
# installed in front of the system's own, and `codesign` would be one of
# them if a package chose to bring it. YCA_BUNDLER names another copy
# than the app's: on the machine that signs, the workflow fetches the
# bundler alone, with scripts/bundler-alone.mjs.
bundler=${YCA_BUNDLER:-$root/app/node_modules/@tauri-apps/cli/tauri.js}

# What is built, in words both steps arrive at by themselves. The first
# leaves them beside what it built, and the second holds them against its
# own before it signs anything.
built_from() {
    printf 'version %s\ncommit %s\nfor %s\nsigned %s\n' \
        "$version" "$(git rev-parse HEAD)" "$target" "$signed"
}

if [ "$steps" != finish ]; then
    # The Rust that is found first has to be able to build for it, which
    # one on an Intel Mac does only with the target added.
    sysroot=$(rustc --print sysroot)
    [ -d "$sysroot/lib/rustlib/$target/lib" ] ||
        fail "the Rust at $(command -v rustc) cannot build for $target; see RELEASING.md"
fi

if [ "$signed" = yes ]; then
    window=$(node -p 'require("./app/package.json").version')
    config=$(node -p 'require("./app/src-tauri/tauri.conf.json").version ?? ""')
    [ "$window" = "$version" ] || fail "Cargo.toml says $version, app/package.json says $window"
    [ -z "$config" ] || [ "$config" = "$version" ] ||
        fail "Cargo.toml says $version, tauri.conf.json says $config"
    grep -q "^## $version " CHANGELOG.md || fail "CHANGELOG.md has no entry for $version"
    if grep -q "^## $version (not yet released)" CHANGELOG.md; then
        fail "CHANGELOG.md still calls $version not yet released"
    fi
    [ -z "$(git status --porcelain)" ] ||
        fail "the working tree has changes; a release is built from a commit"
    # A tag of this version that is there already has to name this commit:
    # the release goes out under that tag, and names its commit as the
    # source of what is in it. This sees the tags of this clone; the
    # release workflow asks GitHub.
    tagged=$(git rev-parse -q --verify "refs/tags/v$version^{commit}") || tagged=
    [ -z "$tagged" ] || [ "$tagged" = "$(git rev-parse HEAD)" ] ||
        fail "the tag v$version names another commit, $tagged; a release is built from the commit its tag names"

    # A release can be followed by another only if it is signed once more,
    # with a key of the project's own: the app updates itself to nothing
    # that is not signed with the key whose public half it was built with.
    [ -s app/src-tauri/updater.pub ] ||
        fail "app/src-tauri/updater.pub, the public half of the update key, is missing"
fi

# What the second step takes. It is asked for before anything is built, so
# that a run of both steps does not find out at the end.
if [ "$signed" = yes ] && [ "$steps" != build ]; then
    [ -n "${APPLE_SIGNING_IDENTITY:-}" ] || fail "APPLE_SIGNING_IDENTITY is not set"
    security find-identity -v -p codesigning | grep -qF "$APPLE_SIGNING_IDENTITY" ||
        fail "no signing identity named '$APPLE_SIGNING_IDENTITY' in the keychain"
    [ -n "${APPLE_API_KEY:-}" ] ||
        fail "no notarisation key: set APPLE_API_KEY, APPLE_API_ISSUER and APPLE_API_KEY_PATH, see RELEASING.md"
    [ -n "${APPLE_API_ISSUER:-}" ] && [ -f "${APPLE_API_KEY_PATH:-}" ] ||
        fail "APPLE_API_KEY needs APPLE_API_ISSUER and the key file at APPLE_API_KEY_PATH"
    [ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ] ||
        fail "TAURI_SIGNING_PRIVATE_KEY is not set: the key updates are signed with, see RELEASING.md"
fi

# What a release has on top of what `tauri dev` and a plain build have. It
# is said here and not in tauri.conf.json, so that working on the app does
# not need the command built first. Both steps are told the same: the
# first builds it into the app's program, the second packs by it.
#
# Only a release updates itself, and so only a release is told where to
# ask for the latest one and which key it has to be signed with. The
# version in the signature has to be the version that is offered, so that
# an older release cannot be passed off as a newer one. An app built
# without this has no updater and makes no connection of its own.
# shellcheck disable=SC2016
extra=$(
    PARTS="$parts" ROOT="$root" SIGNED="$signed" REPOSITORY="$repository" node -e '
        const { PARTS, ROOT, SIGNED, REPOSITORY } = process.env;
        const extra = {
            bundle: {
                externalBin: [`${PARTS}/yca`],
                resources: {
                    [`${ROOT}/LICENSE`]: "LICENSE",
                    [`${PARTS}/THIRD-PARTY-NOTICES.txt`]: "THIRD-PARTY-NOTICES.txt",
                },
            },
        };
        if (SIGNED === "yes") {
            const key = `${ROOT}/app/src-tauri/updater.pub`;
            extra.bundle.createUpdaterArtifacts = true;
            extra.plugins = {
                updater: {
                    pubkey: require("fs").readFileSync(key, "utf8").trim(),
                    endpoints: [`${REPOSITORY}/releases/latest/download/latest.json`],
                    requireSignedVersion: true,
                },
            };
        }
        console.log(JSON.stringify(extra));'
)

# Runs what builds something, without the secrets the second step is
# given. Where the two steps run on separate machines, there are none to
# leave out.
without_secrets() {
    env -u TAURI_SIGNING_PRIVATE_KEY -u TAURI_SIGNING_PRIVATE_KEY_PASSWORD \
        -u APPLE_CERTIFICATE -u APPLE_CERTIFICATE_PASSWORD \
        -u APPLE_API_KEY -u APPLE_API_ISSUER -u APPLE_API_KEY_PATH "$@"
}

# The first step: the programs, built from the source, and the notices of
# what they are built from.
build() {
    rm -rf "$parts" "$built"
    mkdir -p "$parts" "$built"

    # The `yca` command, for the app to carry. The bundler looks for it
    # under the name of what it builds for.
    without_secrets cargo build --release --locked -p yca-cli --target "$target"
    cp "target/$target/release/yca" "$parts/yca-$target"

    without_secrets node scripts/third-party-notices.mjs "$parts/THIRD-PARTY-NOTICES.txt" "$target"

    # The app's own program, with the window built into it. It is left as
    # a program: the app is put together from it in the second step.
    without_secrets npm --prefix app run tauri build -- \
        --no-bundle --target "$target" --config "$extra"
    [ -f "$program" ] || fail "no app was built at $program"

    # What was built is what was meant to be. The command is asked here
    # and not later: the second step starts nothing that was built. It is
    # a program made of the same packages as the rest, and is given no
    # secret either.
    [ "$(without_secrets "$parts/yca-$target" --version)" = "yca $version" ] ||
        fail "the yca command that was built is not $version"
    if [ "$signed" = yes ]; then
        only_for_apple_silicon "$program" "$parts/yca-$target"
    fi

    # What the second step takes, under plain names and in a folder of
    # its own.
    cp "$program" "$built/yca-app"
    cp "$parts/yca-$target" "$built/yca"
    cp "$parts/THIRD-PARTY-NOTICES.txt" "$built/THIRD-PARTY-NOTICES.txt"
    built_from >"$built/built-from.txt"
    echo
    echo "Built, in $built:"
    (cd "$built" && shasum -a 256 yca-app yca THIRD-PARTY-NOTICES.txt | sed 's/^/  /')
    sed 's/^/  /' "$built/built-from.txt"
}

# Every program named is for Apple silicon and nothing else.
only_for_apple_silicon() {
    for binary in "$@"; do
        [ "$(lipo -archs "$binary")" = "arm64" ] ||
            fail "$binary is built for $(lipo -archs "$binary"), not for Apple silicon alone"
    done
}

# One line that stands for an app and everything in it: every folder, file
# and link in it by its path, every file by its SHA-256 and by whether it
# can be run, and every link by where it points. Two copies of an app give
# the same line only if they hold the same.
app_sum() {
    # shellcheck disable=SC2016
    node -e '
        const { createHash } = require("crypto");
        const { lstatSync, readdirSync, readFileSync, readlinkSync } = require("fs");
        const { join } = require("path");
        const [top] = process.argv.slice(1);
        const lines = [];
        const walk = (at) => {
            for (const name of readdirSync(join(top, at)).sort()) {
                const path = join(at, name);
                const stat = lstatSync(join(top, path));
                if (stat.isSymbolicLink()) {
                    lines.push(`link ${path} ${readlinkSync(join(top, path))}`);
                } else if (stat.isDirectory()) {
                    lines.push(`folder ${path}`);
                    walk(path);
                } else if (stat.isFile()) {
                    const sum = createHash("sha256").update(readFileSync(join(top, path))).digest("hex");
                    lines.push(`file ${path} ${stat.mode & 0o111 ? "runs" : "-"} ${sum}`);
                } else {
                    lines.push(`other ${path}`);
                }
            }
        };
        walk("");
        console.log(createHash("sha256").update(lines.join("\n")).digest("hex"));' "$1"
}

# The same for the app of that name inside a disk image. The image is
# attached read only, where the Finder does not show it, and detached
# again; if something still reads from it, such as Spotlight, it is
# detached all the same.
app_sum_in_image() {
    mounted=$(mktemp -d)
    hdiutil attach "$1" -readonly -nobrowse -noautoopen -mountpoint "$mounted" >/dev/null ||
        fail "$1 could not be attached to look at the app in it"
    inside=$(app_sum "$mounted/$2") || inside="none"
    hdiutil detach "$mounted" -quiet || hdiutil detach "$mounted" -quiet -force
    rmdir "$mounted"
    echo "$inside"
}

# The second step: the app, put together from what the first step left,
# and for a release signed, notarised and packed.
finish() {
    # The files by name, and nothing else that may lie beside them. They
    # are put where the bundler looks for them. To this step they are
    # files to pack and to sign: it starts none of them.
    for each in yca-app yca THIRD-PARTY-NOTICES.txt built-from.txt; do
        if [ ! -f "$built/$each" ] || [ -L "$built/$each" ]; then
            fail "target/release-built has no $each; the first step leaves it there, see RELEASING.md"
        fi
    done
    # Built from this commit, as this version, for this kind of release:
    # what an earlier run left, a trial among them, is not signed as it.
    [ "$(cat "$built/built-from.txt")" = "$(built_from)" ] ||
        fail "target/release-built was not built from this commit for this kind of release; run the first step again"
    [ -f "$bundler" ] || fail "no bundler at $bundler; see RELEASING.md"
    mkdir -p "$parts" "$(dirname "$program")"
    cp "$built/yca-app" "$program"
    cp "$built/yca" "$parts/yca-$target"
    cp "$built/THIRD-PARTY-NOTICES.txt" "$parts/THIRD-PARTY-NOTICES.txt"
    # Files handed from one machine to the next arrive without the mark
    # that says they are programs.
    chmod 755 "$program" "$parts/yca-$target"
    chmod 644 "$parts/THIRD-PARTY-NOTICES.txt"
    echo "Taken from $built:"
    (cd "$built" && shasum -a 256 yca-app yca THIRD-PARTY-NOTICES.txt | sed 's/^/  /')

    # Nothing an earlier run left is taken for what this one makes.
    rm -rf "$out"
    if [ "$signed" = yes ]; then
        (cd app && node "$bundler" bundle \
            --target "$target" --bundles "$bundles" --config "$extra")
        # The update key has signed the archive, and nothing after this
        # needs it.
        unset TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PASSWORD
    else
        (cd app && node "$bundler" bundle \
            --target "$target" --bundles "$bundles" --config "$extra" --no-sign)
    fi

    # What the bundler made, by the names it gives it, and nothing that may
    # lie beside it: the app and the archive of it are named after the
    # product, and the disk image after the product, the version and Apple
    # silicon, which the bundler calls aarch64.
    app="$out/macos/$product.app"
    [ -d "$app" ] || fail "no app at $app"

    # What is inside is what was meant to be.
    [ -x "$app/Contents/MacOS/yca" ] || fail "the app carries no yca command"
    [ -f "$app/Contents/Resources/LICENSE" ] || fail "the app carries no LICENSE"
    [ -f "$app/Contents/Resources/THIRD-PARTY-NOTICES.txt" ] || fail "the app carries no notices"

    if [ "$signed" = no ]; then
        echo
        echo "Built, unsigned: $app"
        return
    fi

    only_for_apple_silicon "$app/Contents/MacOS/"*

    # Signed all the way down, notarised, and the ticket attached, so that
    # it opens on a Mac that is offline.
    codesign --verify --deep --strict "$app"
    xcrun stapler validate "$app"
    spctl --assess --type execute "$app"

    image="$out/dmg/${product}_${version}_aarch64.dmg"
    [ -f "$image" ] || fail "no disk image at $image"
    codesign --verify "$image" || codesign --sign "$APPLE_SIGNING_IDENTITY" --timestamp "$image"
    if ! xcrun stapler validate "$image" >/dev/null 2>&1; then
        # The bundler notarised the app; the image around it is a download
        # of its own and gets a ticket of its own.
        xcrun notarytool submit "$image" --wait \
            --key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER"
        xcrun stapler staple "$image"
    fi
    spctl --assess --type open --context context:primary-signature "$image"

    # The release is put together aside, in a folder that goes away again
    # if this step stops. It becomes target/release-files only once every
    # check has passed, so that a run that failed leaves nothing that looks
    # like a release.
    aside=$(mktemp -d "$root/target/release-unfinished.XXXXXX")
    trap 'rm -rf "$aside"' EXIT

    # What an installed app takes to update itself: the app in an archive,
    # and the signature of that archive. The app in it has to be the
    # finished one, signed and with Apple's ticket attached: one that
    # arrives this way is put in place without Gatekeeper ever being asked
    # about it. An installed app takes everything in the archive into
    # itself, so the archive holds the app and nothing else.
    archive="$app.tar.gz"
    [ -f "$archive" ] && [ -f "$archive.sig" ] ||
        fail "no update archive with its signature at $archive"
    unpacked="$aside/unpacked"
    mkdir "$unpacked"
    tar -xzf "$archive" -C "$unpacked"
    [ "$(ls -A "$unpacked")" = "$product.app" ] ||
        fail "the update archive holds more than the app"
    codesign --verify --deep --strict "$unpacked/$product.app"
    xcrun stapler validate "$unpacked/$product.app"

    # The disk image and the archive carry the very app that was checked
    # above, file for file, and not one from an earlier run or one that
    # changed on the way.
    checked=$(app_sum "$app")
    [ "$(app_sum "$unpacked/$product.app")" = "$checked" ] ||
        fail "the app in the update archive is not the app that was checked"
    rm -rf "$unpacked"
    in_image=$(app_sum_in_image "$image" "$product.app")
    [ "$in_image" = "$checked" ] ||
        fail "the app in the disk image is not the app that was checked"

    # What goes on GitHub, under the names it has there. A name with a
    # space in it comes back from GitHub with a dot instead, and the
    # checksum file would no longer name the image.
    staged="$aside/files"
    mkdir "$staged"
    name="CA-for-YubiKey-$version"
    cp "$image" "$staged/$name.dmg"
    (cd "$staged" && shasum -a 256 "$name.dmg" >"$name.dmg.sha256")
    cp "$parts/THIRD-PARTY-NOTICES.txt" "$staged/"
    sum=$(cut -d " " -f 1 "$staged/$name.dmg.sha256")
    cp "$archive" "$staged/$name.app.tar.gz"
    cp "$archive.sig" "$staged/$name.app.tar.gz.sig"

    # What changed, as the changelog says it of this version: the text of
    # the release, and what an installed app shows before it updates
    # itself.
    # shellcheck disable=SC2016
    VERSION="$version" node -e '
        const lines = require("fs").readFileSync("CHANGELOG.md", "utf8").split("\n");
        const rest = lines.slice(lines.findIndex((line) => line.startsWith(`## ${process.env.VERSION} `)) + 1);
        const next = rest.findIndex((line) => line.startsWith("## "));
        console.log(rest.slice(0, next < 0 ? undefined : next).join("\n").trim());' >"$parts/changes.md"

    # The text of the release adds what to hold the download against.
    macos=$(node -p 'require("./app/src-tauri/tauri.conf.json").bundle.macOS.minimumSystemVersion')
    {
        cat "$parts/changes.md"
        # shellcheck disable=SC2016
        printf '\n### Checking the download\n\nSHA-256 of `%s`:\n\n```\n%s\n```\n\n' "$name.dmg" "$sum"
        echo "The app is signed with a Developer ID and notarised by Apple. It runs on Macs with Apple silicon and macOS $macos or newer."
    } >"$aside/release-notes.md"

    # What an installed app asks for when it looks for a newer version. It
    # is written only if the archive, its signature and the key belong
    # together.
    node scripts/update-manifest.mjs \
        --archive "$staged/$name.app.tar.gz" --signature "$staged/$name.app.tar.gz.sig" \
        --key app/src-tauri/updater.pub --version "$version" \
        --url "$repository/releases/download/v$version/$name.app.tar.gz" \
        --notes "$parts/changes.md" --out "$staged/latest.json"

    # Every check has passed: what was put together aside becomes the
    # release.
    rm -rf "$files"
    mv "$staged" "$files"
    mv "$aside/release-notes.md" "$parts/release-notes.md"
    rm -rf "$aside"
    trap - EXIT

    echo
    echo "Release $version, in $files:"
    find "$files" -type f -exec basename {} \; | sort | sed 's/^/  /'
    echo "SHA-256 of the disk image: $sum"
    codesign --display --verbose=2 "$app" 2>&1 | grep -E "^(Authority|TeamIdentifier)=" | sed 's/^/  /'
}

case "$steps" in
build) build ;;
finish) finish ;;
*)
    build
    finish
    ;;
esac
