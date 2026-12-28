#!/usr/bin/env bash
#
# The server under a real systemd, with the units --systemd-unit and
# --systemd-socket write - as docs/systemd.md installs them.
#
# systemd-socket-activate, which the build-and-test job uses, hands over
# sockets, but applies nothing of a unit: not its sandboxing, not Type=notify,
# not DynamicUser= or StateDirectory=. A unit that kills the server at its
# start (RestrictAddressFamilies= without AF_NETLINK did) passes there. Here,
# systemd is PID 1 of a Debian 13 container, and each check asks systemd.
#
#   .github/scripts/systemd-unit.sh <published server folder>
#
# The folder holds a self-contained linux-x64 publish of SMTPServerCLI; the
# container has no .NET. Needs docker, and a container with --privileged.

set -u

publish="$(cd "${1:?the folder of the published server}" && pwd)"
image="smtpservercli-systemd-test"
container="smtpservercli-systemd-test-$$"

docker build --quiet --tag "$image" - > /dev/null <<'DOCKERFILE'
FROM debian:13
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus libicu76 ca-certificates && rm -rf /var/lib/apt/lists/*
ENV container=docker
STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
DOCKERFILE

docker run --detach --name "$container" --privileged --cgroupns=host \
           --volume /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
           --volume "$publish":/opt/smtpservercli:ro \
           "$image" > /dev/null

trap 'docker rm --force "$container" > /dev/null 2>&1' EXIT

in_container() { docker exec "$container" bash -c "$1"; }

state=""
for _ in $(seq 1 100); do
    state="$(in_container 'systemctl is-system-running' 2>/dev/null)"
    case "$state" in running|degraded) break ;; esac
    sleep 0.2
done
echo "systemd in the container: ${state:-not up}"

# Docker mounts everything private; on a machine, systemd makes / shared. It
# mounts a service's credentials in a namespace of its own, and without this
# the service never sees them.
in_container 'mount --make-rshared /'

fault=0
fail() { echo "  FAIL: $1"; fault=1; }

run() {

    local socket="$1" settings="$2"
    local switches="--hostname ci.example.org --local-domain example.org"

    echo
    echo "=== $( [ "$socket" = yes ] && echo "with" || echo "without" ) the socket unit, settings from $settings"

    # The same settings in a file only root can read: the service, which is not
    # root, gets a copy from systemd (LoadCredential=).
    if [ "$settings" = "a file" ]; then
        in_container "mkdir -p /etc/smtpservercli && umask 077 &&
                      printf '%s\n' '{ \"hostname\": \"ci.example.org\", \"localDomains\": [ \"example.org\" ],' \
                                    '  \"limits\": { \"maxMessageSize\": 77777 },' \
                                    '  \"tls\": { \"certificatePassword\": \"only-in-this-file\" } }' > /etc/smtpservercli/smtpserver.json"
        switches="--config-file /etc/smtpservercli/smtpserver.json"
    fi

    in_container "systemctl stop smtpservercli.service smtpservercli.socket 2>/dev/null
                  rm -f /etc/systemd/system/smtpservercli.*
                  rm -rf /var/lib/private/smtpservercli /var/lib/smtpservercli
                  /opt/smtpservercli/SMTPServerCLI $switches --systemd-unit > /etc/systemd/system/smtpservercli.service"

    [ "$socket" = yes ] &&
        in_container "/opt/smtpservercli/SMTPServerCLI $switches --systemd-socket > /etc/systemd/system/smtpservercli.socket
                      systemctl daemon-reload
                      systemctl start smtpservercli.socket"

    in_container "systemctl daemon-reload"

    # Type=notify: "systemctl start" returns once the server said READY=1 -
    # its port has to answer right then, not some time later.
    local started greeting
    started="$(in_container 'systemctl start smtpservercli.service > /dev/null 2>&1; echo $?')"
    greeting="$(in_container 'exec 3<>/dev/tcp/127.0.0.1/2525 && IFS= read -r -t 10 line <&3 && printf "QUIT\r\n" >&3; echo "${line:-}"' 2>/dev/null | tr -d '\r')"

    local size
    size="$(in_container 'exec 3<>/dev/tcp/127.0.0.1/2525 && printf "EHLO ci.test\r\nQUIT\r\n" >&3 && timeout 10 grep -a -o "SIZE [0-9]*" <&3' 2>/dev/null)"

    local open
    open="$(in_container 'find /var/lib/private/smtpservercli -perm /077 | head')"

    local show
    show="$(in_container 'systemctl show smtpservercli.service -p Type -p ActiveState -p SubState -p StatusText')"

    local mode password journal
    mode="$(in_container 'stat -c %a /var/lib/smtpservercli/first-start.txt 2>/dev/null')"
    password="$(in_container "awk '\$1 == \"password\" { print \$2 }' /var/lib/smtpservercli/first-start.txt 2>/dev/null")"
    journal="$(in_container 'journalctl -u smtpservercli --no-pager -o cat')"

    echo "  systemctl start   -> exit code $started"
    echo "  port 2525         -> ${greeting:-nothing}, ${size:-no SIZE}"
    echo "$show" | sed 's/^/  /'
    echo "  first-start.txt   -> mode ${mode:-missing}"

    [ "$started" = 0 ]                                       || fail "systemctl start did not succeed"
    case "$greeting" in 220\ ci.example.org*) ;; *)             fail "the MTA port did not greet once the service had started" ;; esac
    grep -qx "Type=notify"                         <<< "$show" || fail "the unit is not Type=notify"
    grep -qx "ActiveState=active"                  <<< "$show" || fail "the service is not active"
    grep -q  "^StatusText=Accepting mail on port"  <<< "$show" || fail "the server told systemd no status"
    [ -z "$open" ]                                           || fail "open to other users: $open"
    [ "$settings" != "a file" ] || [ "$size" = "SIZE 77777" ] || fail "the server does not have the settings of the file"
    grep -q "other users of this machine"      <<< "$journal" && fail "the server takes systemd's copy of the settings for one others can read"
    [ "$mode" = 600 ]                                        || fail "first-start.txt is not 0600"
    if [ -z "$password" ]; then
        fail "first-start.txt names no password"
    elif grep -qF -- "$password" <<< "$journal"; then
        fail "the first password is in the journal"
    fi

    # STOPPING=1, then exit code 0: a stop, not a crash.
    in_container 'systemctl stop smtpservercli.service'
    local stopped
    stopped="$(in_container 'systemctl show smtpservercli.service -p ActiveState -p Result -p ExecMainStatus')"
    echo "$stopped" | sed 's/^/  /'

    grep -qx "ActiveState=inactive" <<< "$stopped" || fail "systemctl stop did not stop it"
    grep -qx "Result=success"       <<< "$stopped" || fail "the service did not end as a success"
    grep -qx "ExecMainStatus=0"     <<< "$stopped" || fail "the server did not exit with 0"

    if [ "$fault" != 0 ]; then
        echo
        echo "  The journal, without the first-start password:"
        in_container 'journalctl -u smtpservercli -u smtpservercli.socket --no-pager -o cat' |
            { [ -n "$password" ] && grep -vF -- "$password" || cat; } | sed 's/^/  | /' | tail -60
    fi

}

run no  "switches"
run yes "a file"

echo
[ "$fault" = 0 ] && echo "The units work under systemd." || echo "The units do not work under systemd."
exit "$fault"
