#!/bin/sh
# Runs the checks and tests in containers:  ./test.sh
# The tests use the real ssh-keygen, sshd and ssh. Nothing of the host is touched;
# the part with a FAT file system needs a privileged container (a loop mount).
# BUILD_HOST=user@host runs it there over SSH; BUILD_WRAP goes before docker, ex. "flock -w 3600 /tmp/build.lock".
set -eu
cd "$(dirname "$0")"
golang=golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
trixie=debian:trixie-slim
node=node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
limits="--memory=1500m --memory-swap=1500m"
on() { # a command, here or on the build host
	if [ -n "${BUILD_HOST:-}" ]; then ssh "$BUILD_HOST" "${BUILD_WRAP:-} $1"; else sh -c "${BUILD_WRAP:-} $1"; fi
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Go with OpenSSH, built once and then taken from the cache; trixie is MOS's base.
image=mos-ssh-access-test
printf '%s\n' "FROM $golang AS go" "FROM $trixie" 'COPY --from=go /usr/local/go /usr/local/go' \
	'ENV PATH=/usr/local/go/bin:/usr/sbin:/usr/bin:/sbin:/bin' \
	'RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends gcc libc6-dev jq shellcheck openssh-server openssh-client sshpass dosfstools procps >/dev/null' >"$tmp/Dockerfile"
on "docker build -q $limits -t $image -" <"$tmp/Dockerfile" >/dev/null

# Each archive is made first: in a pipe a failed tar would go unnoticed.
# no settings.json in the repository: the defaults are in the program, and a file here could replace saved settings
root=
[ ! -f settings.json ] || root=settings.json
tar -cf "$tmp/src.tar" go.mod release_test.go page/plugin.config.js page/vite.config.js $root main.go main_test.go internal functions maintainer.json plugins build.sh test.sh test
on "docker run --rm -i --network none $limits $image sh -euc 'mkdir -m 700 /root/w /root/t; cd /root/w; tar x
		export TMPDIR=/root/t HOME=/root
		gofmt -d . >&2
		test -z \"\$(gofmt -l .)\"
		go vet ./...
		GOARCH=arm64 go vet ./...
		shellcheck -S warning functions build.sh test.sh test/*.sh
		for f in maintainer.json plugins/*.json; do jq -e . \$f >/dev/null; done
		go test -race -p 2 -count=1 ./...
		CGO_ENABLED=0 go build -o /usr/bin/plugins/mos-ssh-access .
		sh test/e2e.sh'" <"$tmp/src.tar"

# Each check broken on purpose; in runs of their own, as it takes the longest.
for part in 0 1; do
	on "docker run --rm -i --network none $limits $image sh -euc 'mkdir -m 700 /root/w /root/t; cd /root/w; tar x
			export TMPDIR=/root/t HOME=/root
			PARTS=2 PART=$part sh test/mutate.sh'" <"$tmp/src.tar"
done

# The same login tests with the keys on a FAT file system, mounted as MOS mounts its stick.
on "docker run --rm -i --network none --privileged $limits $image sh -euc 'mkdir -m 700 /root/w; cd /root/w; tar x
		CGO_ENABLED=0 go build -o /usr/bin/plugins/mos-ssh-access .
		FAT=1 sh test/e2e.sh'" <"$tmp/src.tar"

# The page's own logic.
tar -cf "$tmp/page.tar" page/package.json page/src page/test
on "docker run --rm -i --network none $limits $node sh -euc 'mkdir /w; cd /w; tar x; node --test page/test/*.test.js'" <"$tmp/page.tar"
