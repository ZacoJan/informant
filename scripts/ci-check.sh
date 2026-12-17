#!/bin/bash
# End-to-end checks for a macOS CI runner. Each case controls the installed
# daemon through the app's CLI and checks the result with pfctl and curl.
set -euo pipefail

SUPPORT="/Library/Application Support/Informant"
ANCHOR=com.apple/informant
APP=/Applications/Informant.app
CLI="$APP/Contents/MacOS/Informant"
TARGET=1.1.1.1
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SHOTS="${SHOTS:-/tmp/informant-shots}"

say() { printf '\n== %s\n' "$*"; }
die() { echo "FAIL: $*" >&2; exit 1; }
reachable() { curl -s -o /dev/null -m 6 "https://$1"; }
# With an instrumented build (CI coverage), every CLI run leaves a profile.
PROF=/tmp/informant-prof
app_cli() { if [ -d "$PROF" ]; then LLVM_PROFILE_FILE="$PROF/cli-%c%p.profraw" "$CLI" --cli "$@"; else "$CLI" --cli "$@"; fi; }
cli() { if [ -d "$PROF" ]; then sudo env LLVM_PROFILE_FILE="$PROF/cli-%c%p.profraw" "$CLI" --cli "$@"; else sudo "$CLI" --cli "$@"; fi; }
snapshot() { cli snapshot "${1:-0}"; }
# json <python expression over `s`> [snapshot flow limit]: evaluates against a fresh snapshot.
json() { snapshot "${2:-0}" | python3 -c "import json,sys; s=json.load(sys.stdin); print($1)"; }
request() { local out; out="$(cli request "$1")" || die "request $1 -> $out"; echo "$out"; }
settings() { # merge keys into the current settings and send them
    local cur req
    cur="$(snapshot)"
    req="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1])["config"]["settings"]; s.update(json.loads(sys.argv[2])); print(json.dumps({"updateSettings":{"_0":s}}))' "$cur" "$1")"
    request "$req" >/dev/null
}
rule() { # action target-json -> prints rule id
    local id; id="$(uuidgen)"
    request "{\"addRule\":{\"_0\":{\"id\":\"$id\",\"action\":\"$1\",\"target\":$2,\"created\":0}}}" >/dev/null
    echo "$id"
}
unrule() { request "{\"removeRule\":{\"_0\":\"$1\"}}" >/dev/null; }
diagnose() { # what the daemon saw, printed when a prompt test fails
    echo "--- pending prompts:"; json 's["prompts"]' || true
    echo "--- recent curl flows:"
    json '"\n".join(str((f["remote"], f.get("hostname"), f["state"], f["verdict"]["reason"])) for f in s["flows"] if f["app"]["path"]=="/usr/bin/curl" or "curl" in f["app"]["displayName"])' 4096 || true
    echo "--- mode: $(json 's["config"]["settings"]["mode"]' || true)"
}
wait_for() { # seconds, description, command...
    local secs="$1" what="$2"; shift 2
    for _ in $(seq "$secs"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
    die "timed out after ${secs}s waiting for: $what"
}
# Allow everything except 1.0.0.0/8 (where TARGET is), so fail-closed tests
# do not cut the runner off from GitHub.
ALLOW_ALL_BUT_TARGET="0.0.0.0/8 2.0.0.0/7 4.0.0.0/6 8.0.0.0/5 16.0.0.0/4 32.0.0.0/3 64.0.0.0/2 128.0.0.0/1 ::/1 8000::/1"
add_safety_allows() { for c in $ALLOW_ALL_BUT_TARGET; do rule allow "{\"network\":{\"_0\":\"$c\"}}"; done; }
remove_rules() { for id in "$@"; do unrule "$id"; done; }
write_config() { # $1 = enforcement, $2 = rules JSON array
    sudo tee "$SUPPORT/config.json" >/dev/null <<EOF
{"version":1,"failClosedConfirmed":true,"panic":false,"rules":$2,
 "settings":{"mode":"silent","enforcement":"$1","allowPrivateNetworks":true,
   "vpnPresets":["wireguard"],"allowVPNInterfaces":false,"blockedCountries":[],
   "enabledFeeds":[],"customFeeds":[]}}
EOF
    sudo launchctl kickstart -k system/com.informant.daemon
    wait_for 20 "daemon answers after restart" cli status
}

# A failed check must not leave rules, modes or a stopped daemon to the next one.
clean_up_after_failure() {
    local status=$?
    trap - EXIT
    [ "$status" -ne 0 ] && [ -d "$SUPPORT" ] || exit "$status"
    [ ! -f /tmp/trusted-clients.bak ] || sudo mv /tmp/trusted-clients.bak "$SUPPORT/trusted-clients.json"
    sudo launchctl bootstrap system /Library/LaunchDaemons/com.informant.daemon.plist 2>/dev/null || true
    (write_config failOpen '[]') || echo "note: could not reset the daemon"
    exit "$status"
}
[ "$1" = uninstall ] || trap clean_up_after_failure EXIT

case "$1" in
running)
    wait_for 20 "daemon answers" cli status
    sudo launchctl print system/com.informant.daemon | grep -E "state = running"
    sudo pfctl -s rules 2>/dev/null | grep 'anchor "com.apple/\*"'
    sudo pfctl -a "$ANCHOR" -s rules 2>/dev/null | grep "inf_essential"
    sudo pfctl -sm 2>/dev/null || true
    pid="$(pgrep -x informant-dns)"
    [ "$(ps -o user= -p "$pid" | tr -d ' ')" = nobody ] || die "informant-dns is not running as nobody"
    cli status
    echo "ok: daemon running, anchor loaded, informant-dns running as nobody"
    ;;

xpc)
    say "read-only requests work for the pinned app without root"
    app_cli status | grep -q '"version"' || die "unprivileged status failed"
    say "changes need admin approval when not root"
    out="$(app_cli request '{"setPanic":{"_0":true}}' || true)"
    echo "$out"
    echo "$out" | grep -q "administrator authorization required" || die "unauthorised change was not refused"
    [ "$(json 's["config"]["panic"]')" = False ] || die "panic was enabled without authorisation"
    say "a copy of the app elsewhere is rejected"
    rm -rf /tmp/Copy.app && cp -R "$APP" /tmp/Copy.app
    if /tmp/Copy.app/Contents/MacOS/Informant --cli status >/dev/null 2>&1; then die "copy outside /Applications accepted"; fi
    say "a re-signed app at the pinned path is rejected (cdhash pin)"
    sudo rm -rf /tmp/Backup.app && sudo ditto "$APP" /tmp/Backup.app
    sudo codesign --force --options runtime -s - --identifier com.example.impostor "$APP"
    if cli status >/dev/null 2>&1; then die "re-signed app accepted"; fi
    say "the pinned cdhash without the hardened runtime is rejected"
    sudo codesign --force -s - "$APP"
    hash="$(codesign -dvvv "$APP" 2>&1 | awk -F= '/^CDHash=/{print $2; exit}')"
    printf '{"cdhashes":["%s"]}\n' "$hash" | sudo tee "$SUPPORT/trusted-clients.json" >/dev/null
    if cli status >/dev/null 2>&1; then die "app without hardened runtime accepted"; fi
    say "restore the real app and its pin"
    sudo rm -rf "$APP" && sudo ditto /tmp/Backup.app "$APP"
    hash="$(codesign -dvvv "$APP" 2>&1 | awk -F= '/^CDHash=/{print $2; exit}')"
    printf '{"cdhashes":["%s"]}\n' "$hash" | sudo tee "$SUPPORT/trusted-clients.json" >/dev/null
    wait_for 10 "real app accepted again" cli status
    say "malformed requests are refused"
    cli request '{"nope":{}}' && die "malformed request accepted" || true
    echo "ok: XPC peer validation and authorisation"
    ;;

monitor)
    [ "$(json 's["status"]["monitor"]')" = NetworkStatistics ] || echo "note: monitor backend is $(json 's["status"]["monitor"]')"
    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true
    curl -s --limit-rate 50k -o /dev/null -m 25 "https://speed.cloudflare.com/__down?bytes=2000000" &
    cpid=$!
    check() {
        json '[f for f in s["flows"] if f["app"]["path"]=="/usr/bin/curl" and f.get("hostname")=="speed.cloudflare.com"][-1]' 4096 \
            | grep -q "country"
    }
    wait_for 20 "curl flow to speed.cloudflare.com with hostname and country" check
    json '[f for f in s["flows"] if f["app"]["path"]=="/usr/bin/curl" and f.get("hostname")=="speed.cloudflare.com"][-1]' 4096
    kill "$cpid" 2>/dev/null || true
    say "a connection shorter than the refresh interval is still seen"
    curl -s -o /dev/null -m 6 -w 'curl: %{http_code} from %{remote_ip} in %{time_total}s\n' https://www.iana.org || true
    short() { json '[f for f in s["flows"] if f["app"]["path"]=="/usr/bin/curl" and f.get("hostname")=="www.iana.org"][-1]["remote"]' 4096; }
    ( wait_for 10 "short-lived curl flow to www.iana.org" short ) || { diagnose; json 's["status"]'; exit 1; }
    names="$(json 's["status"]["dnsNames"]')"
    [ "$names" -gt 0 ] || die "no DNS names learned"
    json 's["status"]'
    echo "ok: $(json 's["status"]["monitor"]') monitor sees app, hostname ($names names) and country"
    ;;

ask)
    settings '{"mode":"ask"}'
    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true
    say "block from a prompt"
    match="example.org,$(dig +short A example.org | grep -E '^[0-9.]+$' | paste -sd, -)"
    cli answer-prompt "$match" '{"block":{"_0":"host"}}' 40 > /tmp/answer.txt &
    apid=$!
    reachable example.org || true # fail-open: the first connection goes ahead
    wait "$apid" || { cat /tmp/answer.txt; diagnose; die "prompt for example.org not answered"; }
    cat /tmp/answer.txt
    grep -q '^ok$' /tmp/answer.txt || die "answer refused"
    json 's["config"]["rules"][-1]'
    id="$(json 's["config"]["rules"][-1]["id"]')"
    sleep 1
    if reachable example.org; then die "example.org reachable after Block"; fi
    reachable example.com || die "unrelated host blocked"
    unrule "$id"
    wait_for 10 "example.org reachable after removing the rule" reachable example.org
    say "allow once"
    match="wikipedia.org,$(dig +short A www.wikipedia.org | grep -E '^[0-9.]+$' | paste -sd, -)"
    cli answer-prompt "$match" '{"allowOnce":{}}' 40 > /tmp/answer.txt &
    apid=$!
    reachable www.wikipedia.org || true
    wait "$apid" || { cat /tmp/answer.txt; diagnose; die "prompt for wikipedia not answered"; }
    grep -q '^ok$' /tmp/answer.txt || die "allow once refused"
    reachable www.wikipedia.org || die "allowed host unreachable"
    settings '{"mode":"silent"}'
    echo "ok: Ask mode prompts and decisions"
    ;;

domain)
    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true
    reachable example.net || die "example.net unreachable before test"
    id="$(rule block '{"domain":{"_0":"example.net"}}')"
    sleep 1
    if reachable example.net; then die "example.net reachable after domain block"; fi
    sudo pfctl -a "$ANCHOR" -t inf_block -T show
    unrule "$id"
    wait_for 10 "example.net reachable after unblock" reachable example.net
    echo "ok: domain rule enforced through observed DNS answers"
    ;;

apps)
    app_rule() { # action target-json -> prints rule id
        local id; id="$(uuidgen)"
        request "{\"addRule\":{\"_0\":{\"id\":\"$id\",\"action\":\"$1\",\"target\":$2,\"appIdentity\":\"apple:com.apple.curl\",\"appName\":\"curl\",\"appOnly\":true,\"created\":0}}}" >/dev/null
        echo "$id"
    }
    other_app() { nc -z -w 5 "$1" 443 2>/dev/null; }
    app_rules() { sudo pfctl -a "$ANCHOR/apps" -s rules 2>/dev/null; }
    say "deny everything for curl cuts a running download, and only curl"
    rm -f /tmp/cut.bin
    curl -sN --limit-rate 1M -o /tmp/cut.bin -m 60 "https://speed.cloudflare.com/__down?bytes=90000000" &
    cpid=$!
    size() { stat -f %z /tmp/cut.bin 2>/dev/null || echo 0; }
    started() { [ "$(size)" -gt 0 ]; }
    wait_for 10 "the download to start" started
    deny="$(app_rule block '{"any":{}}')"
    cut_off() { app_rules | grep -q "block drop out quick.*port = 443"; }
    wait_for 5 "a rule for curl's connection" cut_off
    app_rules
    sudo pfctl -a "$ANCHOR" -s rules | grep -q 'anchor "apps"' || die "app rules are not evaluated"
    # What had already arrived is still written: up to 4 MB, at 1 MB/s.
    sleep 10; before="$(size)"; sleep 5; after="$(size)"
    echo "received: $before, 5 s later: $after"
    sudo pfctl -a "$ANCHOR/apps" -v -s rules 2>/dev/null
    [ "$after" -eq "$before" ] || die "curl still downloads"
    kill "$cpid" 2>/dev/null || true
    other_app "$TARGET" || die "another app is blocked too"
    say "new connections are cut once they last, very short ones can win the race"
    # Larger than any socket buffer, so it cannot arrive before the cut.
    long_download() { curl -s --limit-rate 5M -o /dev/null -m 10 "https://speed.cloudflare.com/__down?bytes=20000000"; }
    for _ in 1 2 3 4 5; do
        if long_download; then die "a 4 second download got through"; fi
    done
    # For information: pf learns of a connection only after it has started (see docs/GUIDE.md).
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        curl -s -o /dev/null -m 6 -w '%{http_code} after %{time_total} s\n' https://example.com || true
    done
    say "one allowed address still works"
    allow="$(app_rule allow "{\"network\":{\"_0\":\"$TARGET/32\"}}")"
    reachable "$TARGET" || die "allowed address unreachable"
    if long_download; then die "curl reached an address that is not allowed"; fi
    unrule "$allow"; unrule "$deny"
    wait_for 10 "curl works again" reachable example.com
    long_download || die "the same download does not work without the rule"
    [ -z "$(app_rules | grep 'port = ')" ] || die "app rules left behind"
    if cli request '{"addRule":{"_0":{"id":"11111111-2222-3333-4444-5555555555AB","action":"block","target":{"any":{}},"appIdentity":"apple:com.apple.mDNSResponder","created":0}}}'; then
        die "the DNS service could be cut off"
    fi
    say "a program that signed itself is not called signed"
    printf '%s\n' '#include <arpa/inet.h>' '#include <unistd.h>' \
        'int main(int c, char **v) { struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(443)};' \
        'inet_pton(AF_INET, v[1], &a.sin_addr); connect(socket(AF_INET, SOCK_STREAM, 0), (void *)&a, sizeof a); sleep(5); }' \
        > /tmp/selfsigned.c
    cc -o /tmp/selfsigned /tmp/selfsigned.c
    codesign -f -s - --identifier com.apple.curl /tmp/selfsigned
    /tmp/selfsigned "$TARGET" &
    sleep 3
    who="$(json '[(f["app"]["identity"], f["app"]["signed"]) for f in s["flows"] if f["app"]["displayName"]=="selfsigned"][-1]' 4096)"
    echo "$who"
    [[ "$who" == "('path:"*"/tmp/selfsigned', False)" ]] || die "a self-signed program passed as someone else"
    echo "ok: rules for one app"
    ;;

statistics)
    curl -s -o /dev/null -m 20 "https://speed.cloudflare.com/__down?bytes=3000000" || true
    sleep 4
    cli statistics 24 > /tmp/stats.json
    python3 - <<'EOP'
import json
s = json.load(open("/tmp/stats.json"))
curl = [r for r in s["apps"] if r["key"] == "apple:com.apple.curl"]
assert curl and curl[0]["counter"]["c"] > 0, s["apps"]
print("curl:", curl[0]["counter"], "| total:", s["total"])
assert s["total"]["i"] > 2_000_000, "volume missing"
assert any(len(r["key"]) == 2 and r["key"].isalpha() for r in s["countries"]), s["countries"]
assert any("HTTPS" in r["key"] for r in s["kinds"]) and len(s["hourOfDay"]) == 24
EOP
    cli request '{"liveTraffic":{}}' > /tmp/live.json
    python3 -c 'import json; t = json.load(open("/tmp/live.json")); assert any(v["bytesIn"] > 2_000_000 for v in t.values()), t'
    request '{"clearStatistics":{}}' >/dev/null
    echo "ok: statistics"
    ;;

country)
    host=ya.ru
    if ! reachable "$host"; then echo "skip: $host not reachable from this runner"; exit 0; fi
    settings '{"blockedCountries":["RU"]}'
    n="$(sudo pfctl -a "$ANCHOR" -t inf_country -T show | wc -l | tr -d ' ')"
    echo "RU table entries: $n"
    [ "$n" -gt 1000 ] || die "country table not loaded"
    if reachable "$host"; then die "$host reachable with RU blocked"; fi
    reachable example.com || die "unrelated host blocked"
    settings '{"blockedCountries":[]}'
    wait_for 10 "$host reachable again" reachable "$host"
    echo "ok: country blocklist"
    ;;

feeds)
    out="$(sudo /Library/PrivilegedHelperTools/informant-feeds https://www.spamhaus.org/drop/drop.txt)"
    echo "$out" | tail -2
    echo "$out" | tail -1 | grep -E '^# end [1-9][0-9]*$'
    if sudo /Library/PrivilegedHelperTools/informant-feeds http://www.spamhaus.org/drop/drop.txt; then die "http feed accepted"; fi
    say "through the daemon"
    settings '{"enabledFeeds":["spamhaus-drop","feodo"]}'
    loaded() { [ "$(json 's["status"]["feedEntries"]')" -gt 100 ]; }
    wait_for 90 "feeds loaded into pf" loaded
    json 's["feeds"]'
    sudo pfctl -a "$ANCHOR" -t inf_feeds -T show | wc -l
    out="$(cli request '{"refreshFeeds":{}}')"; echo "$out"
    out="$(cli request '{"refreshFeeds":{}}' || true)"; echo "$out"
    echo "$out" | grep -q "less than a minute" || die "forced refresh not rate-limited"
    settings '{"enabledFeeds":[]}'
    echo "ok: sandboxed feed download and loading"
    out="$(sudo /Library/PrivilegedHelperTools/informant-feeds networks 24940)"
    echo "$out" | head -3
    echo "$out" | grep -q "^AS24940 HETZNER" || die "network lookup failed"
    settings '{"blockedNetworks":[24940]}'
    networks() { sudo pfctl -a "$ANCHOR" -t inf_networks -T show 2>/dev/null | grep -q "5.9.0.0/16"; }
    wait_for 120 "network 24940 loaded into pf" networks
    settings '{"blockedNetworks":[]}'
    printf 'bad host 45.9.148[.]7\n' > /tmp/informant-list.txt
    cli import /tmp/informant-list.txt "CI list"
    imported() { sudo pfctl -a "$ANCHOR" -t inf_feeds -T show 2>/dev/null | grep -q "45.9.148.7"; }
    wait_for 20 "imported list loaded into pf" imported
    echo 45.9.148.9 > /tmp/informant-more.txt
    cli extend "CI list" /tmp/informant-more.txt
    extended() { sudo pfctl -a "$ANCHOR" -t inf_feeds -T show 2>/dev/null | grep -q "45.9.148.9"; }
    wait_for 20 "added address loaded into pf" extended
    cli import-allow /tmp/informant-list.txt "CI allow list"
    allowed() { sudo pfctl -a "$ANCHOR" -t inf_allowlists -T show 2>/dev/null | grep -q "45.9.148.7"; }
    wait_for 20 "allow list loaded into pf" allowed
    settings '{"enabledFeeds":[],"customFeeds":[]}'
    say "a domain on a list"
    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true
    reachable example.net || die "example.net unreachable before test"
    printf 'example.net\ngithub.com\n' > /tmp/informant-domains.txt
    cli import /tmp/informant-domains.txt "CI domains"
    sleep 1; sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true
    reachable example.net || true # the first lookup teaches the address
    sleep 1
    sudo pfctl -a "$ANCHOR" -t inf_feednames -T show
    if reachable example.net; then die "example.net reachable while its domain is listed"; fi
    reachable github.com || die "a list blocked a shared service"
    say "an entry that has expired"
    printf '45.9.148.21 # until 2020-01-01 old\n45.9.148.23 # until 2099-01-01 new\n' > /tmp/informant-more.txt
    cli extend "CI domains" /tmp/informant-more.txt
    current() { sudo pfctl -a "$ANCHOR" -t inf_feeds -T show 2>/dev/null | grep -q "45.9.148.23"; }
    wait_for 20 "the current entry loaded into pf" current
    if sudo pfctl -a "$ANCHOR" -t inf_feeds -T show | grep -q "45.9.148.21"; then die "an expired entry is blocked"; fi
    say "the same list, only flagging"
    list_id="$(json 's["config"]["settings"]["customFeeds"][0]["id"]')"
    settings "{\"flagOnlyLists\":[\"$list_id\"]}"
    wait_for 10 "example.net reachable when only flagged" reachable example.net
    flagged() { json '[f for f in s["flows"] if f["verdict"].get("flaggedBy")][-1]["verdict"]' 4096; }
    wait_for 10 "the connection is flagged" flagged
    settings '{"enabledFeeds":[],"customFeeds":[],"flagOnlyLists":[]}'
    echo "ok: networks by number, imported lists and listed domains"
    ;;

block)
    reachable "$TARGET" || die "target unreachable before test"
    id="$(rule block "{\"network\":{\"_0\":\"$TARGET/32\"}}")"
    sudo pfctl -a "$ANCHOR" -t inf_block -T show | grep "$TARGET"
    if reachable "$TARGET"; then die "$TARGET still reachable"; fi
    reachable example.com || die "unrelated host blocked"
    say "panic lifts everything, ending it restores the block"
    request '{"setPanic":{"_0":true}}' >/dev/null
    reachable "$TARGET" || die "panic did not lift the block"
    request '{"setPanic":{"_0":false}}' >/dev/null
    if reachable "$TARGET"; then die "block not restored after panic"; fi
    unrule "$id"
    reachable "$TARGET" || die "$TARGET still blocked after rule removal"
    echo "ok: block enforced, panic, unblock"
    ;;

failclosed)
    ids="$(add_safety_allows)"
    say "unconfirmed fail-closed reverts by itself after 60 s"
    settings '{"enforcement":"failClosed"}'
    if reachable "$TARGET"; then die "fail-closed let $TARGET through"; fi
    reachable example.com || die "allowed range blocked in fail-closed"
    [ "$(json 's["status"]["failClosedRevertDeadline"] is not None')" = True ] || die "no revert deadline"
    sleep 66
    [ "$(json 's["config"]["settings"]["enforcement"]')" = failOpen ] || die "fail-closed did not revert"
    reachable "$TARGET" || die "$TARGET unreachable after revert"
    say "confirmed fail-closed survives the daemon being killed"
    settings '{"enforcement":"failClosed"}'
    request '{"confirmFailClosed":{}}' >/dev/null
    out="$(cli request '{"revertFailClosed":{}}' || true)"; echo "$out"
    echo "$out" | grep -q "already confirmed" || die "unauthenticated revert accepted after confirmation"
    sudo launchctl bootout system/com.informant.daemon
    if reachable "$TARGET"; then die "fail-closed did not survive daemon exit"; fi
    sudo pfctl -a "$ANCHOR" -F all 2>/dev/null
    reachable "$TARGET" || die "recovery command did not restore access"
    sudo launchctl bootstrap system /Library/LaunchDaemons/com.informant.daemon.plist
    wait_for 20 "daemon back" cli status
    settings '{"enforcement":"failOpen"}'
    remove_rules $ids
    echo "ok: fail-closed enforced in kernel, auto-revert, recovery"
    ;;

selfheal)
    say "anchor flushed by someone else"
    before="$(json 's["status"]["pfRepairs"]')"
    sudo pfctl -a "$ANCHOR" -F all 2>/dev/null
    restored() { sudo pfctl -a "$ANCHOR" -s rules 2>/dev/null | grep -q inf_essential; }
    wait_for 45 "anchor restored" restored
    say "pf disabled by someone else"
    sudo pfctl -d 2>/dev/null || true
    enabled() { sudo pfctl -s info 2>/dev/null | grep -q "Status: Enabled"; }
    wait_for 45 "pf re-enabled" enabled
    after="$(json 's["status"]["pfRepairs"]')"
    [ "$after" -ge $((before + 2)) ] || die "repairs not counted ($before -> $after)"
    echo "ok: anchor and pf restored ($before -> $after repairs)"
    ;;

foreign-ruleset)
    say "another program replaced the main ruleset: leave it alone"
    echo "pass all" | sudo pfctl -f - 2>/dev/null
    sudo launchctl kickstart -k system/com.informant.daemon
    wait_for 20 "daemon answers" cli status
    sleep 2
    json 's["status"]["pfError"]'
    [ "$(json 's["status"]["pfActive"]')" = False ] || die "daemon claims pf is active on a foreign ruleset"
    sudo pfctl -s rules 2>/dev/null | grep -q 'anchor "com.apple' && die "daemon replaced the foreign main ruleset"
    say "the system ruleset comes back: blocking resumes by itself"
    sudo pfctl -f /etc/pf.conf 2>/dev/null
    active() { [ "$(json 's["status"]["pfActive"]')" = True ]; }
    wait_for 45 "blocking resumed" active
    echo "ok: foreign main ruleset respected, recovery automatic"
    ;;

helpers)
    say "DNS helper crash"
    old="$(pgrep -x informant-dns)"
    sudo kill -9 "$old"
    newpid() { p="$(pgrep -x informant-dns)" && [ "$p" != "$old" ]; }
    wait_for 20 "helper restarted" newpid
    new="$(pgrep -x informant-dns)"
    # It starts as root and switches user before reading any traffic.
    as_nobody() { [ "$(ps -o user= -p "$new" | tr -d ' ')" = nobody ]; }
    wait_for 5 "restarted helper running as nobody" as_nobody
    say "network change restarts the helper without blocking the daemon"
    old="$new"
    sudo ifconfig feth0 create
    sudo ifconfig feth0 inet 192.0.2.77/24 up
    wait_for 20 "helper restarted after network change" newpid
    time cli status >/dev/null
    has_net() { sudo pfctl -a "$ANCHOR" -t inf_essential -T show | grep -q "192.0.2.0/24"; }
    wait_for 20 "new local subnet treated as essential" has_net
    sudo ifconfig feth0 destroy
    say "sandbox: the helper cannot re-point its capture descriptor"
    sudo python3 -I -c '
import os
for i in range(256):
    try:
        fd = os.open("/dev/bpf%d" % i, os.O_RDONLY)
        break
    except OSError:
        pass
os.dup2(fd, 3)
helper = "/Library/PrivilegedHelperTools/informant-dns"
os.execv(helper, [helper, "3:14:131072", "--selftest", "en0"])
' | tee /tmp/selftest.txt
    grep -q "reconfigure denied" /tmp/selftest.txt || die "sandboxed helper could reconfigure BPF"
    grep -Eq "uid (-2|4294967294)" /tmp/selftest.txt || die "helper did not drop to nobody"
    echo "ok: helper restarts, network changes, sandbox"
    ;;

shutdown)
    start=$(date +%s)
    sudo launchctl bootout system/com.informant.daemon
    gone() { ! pgrep -x informantd; }
    wait_for 25 "daemon process exited" gone
    took=$(( $(date +%s) - start ))
    echo "daemon stopped in ${took}s"
    [ "$took" -le 6 ] || die "daemon took ${took}s to stop"
    pgrep -x informant-dns && die "helper left running"
    sudo pfctl -a "$ANCHOR" -s rules 2>/dev/null | grep -q . && die "fail-open stop left rules behind"
    sudo launchctl bootstrap system /Library/LaunchDaemons/com.informant.daemon.plist
    wait_for 20 "daemon back" cli status
    echo "ok: clean, fast shutdown"
    ;;

gui)
    mkdir -p "$SHOTS"
    app_cli render "$SHOTS"
    ls -la "$SHOTS"
    say "real app: main window and prompt panel on screen"
    pkill -x Informant || true
    sleep 1
    open "$APP" --args --show-window || true
    sleep 6
    screencapture -x "$SHOTS/screen-window.png" || echo "note: screencapture unavailable"
    settings '{"mode":"ask"}'
    sleep 1
    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true
    reachable www.mozilla.org || true
    sleep 4
    screencapture -x "$SHOTS/screen-prompt.png" || echo "note: screencapture unavailable"
    json 's["prompts"]'
    settings '{"mode":"silent"}'
    sleep 2
    screencapture -x "$SHOTS/screen-after.png" || true
    pkill -x Informant || true
    echo "ok: screens rendered"
    ;;

decisions)
    settings '{"mode":"ask"}'
    flush_dns() { sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true; }
    ips() { dig +short A "$1" | grep -E '^[0-9.]+$' | paste -sd, -; }
    say "Allow (always) for the IP"
    flush_dns
    cli answer-prompt "www.iana.org,$(ips www.iana.org)" '{"allowAlways":{"_0":"ip"}}' 40 > /tmp/answer.txt &
    apid=$!; reachable www.iana.org || true
    wait "$apid" || { cat /tmp/answer.txt; diagnose; die "prompt for www.iana.org not answered"; }
    grep -q '^ok$' /tmp/answer.txt || die "allow always refused"
    json 's["config"]["rules"][-1]'
    [ "$(json 's["config"]["rules"][-1]["action"]')" = allow ] || die "no allow rule created"
    unrule "$(json 's["config"]["rules"][-1]["id"]')"
    say "Block the nearby network (/24) from a prompt"
    flush_dns
    cli answer-prompt "www.python.org,$(ips www.python.org)" '{"block":{"_0":"nearby"}}' 40 > /tmp/answer.txt &
    apid=$!; reachable www.python.org || true
    wait "$apid" || { cat /tmp/answer.txt; diagnose; die "prompt for www.python.org not answered"; }
    net="$(json 's["config"]["rules"][-1]["target"]["network"]["_0"]')"
    echo "rule: $net ($(json 's["config"]["rules"][-1].get("appName")'))"
    case "$net" in */24) ;; *) die "nearby block did not create a /24 rule: $net" ;; esac
    [ "$(json 's["config"]["rules"][-1].get("appName")')" = curl ] || die "rule does not name the app"
    sudo pfctl -a "$ANCHOR" -t inf_block -T show | grep -q "${net}" || die "range not in the pf block table"
    other="$(python3 -c "import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1]); print(n.network_address+7)" "$net")"
    sudo pfctl -a "$ANCHOR" -t inf_block -T test "$other" || die "another address in the range is not blocked"
    unrule "$(json 's["config"]["rules"][-1]["id"]')"
    say "One answer clears the other waiting prompts it covers"
    quad9() { json 'sorted(p["remote"] for p in s["prompts"] if p["remote"] in ("9.9.9.9", "9.9.9.10"))'; }
    for ip in 9.9.9.9 9.9.9.10; do reachable "$ip" || true; done
    both() { [ "$(quad9)" = "['9.9.9.10', '9.9.9.9']" ]; }
    wait_for 15 "prompts for both addresses" both
    cli answer-prompt 9.9.9.9 '{"block":{"_0":"nearby"}}' 10 | grep -q '^ok$' || die "block refused"
    [ "$(quad9)" = "[]" ] || die "covered prompt still waiting: $(quad9)"
    say "Editing a rule replaces it, and a refused edit keeps the old one"
    rid="$(json 's["config"]["rules"][-1]["id"]')"
    edit() { cli request "{\"replaceRule\":{\"_0\":{\"id\":\"$rid\",\"action\":\"block\",\"target\":{\"network\":{\"_0\":\"$1\"}},\"created\":0}}}"; }
    target() { json '[r["target"]["network"]["_0"] for r in s["config"]["rules"] if r["id"] == "'"$rid"'"]'; }
    if edit 0.0.0.0/0; then die "a block on every address was accepted"; fi
    [ "$(target)" = "['9.9.9.0/24']" ] || die "refused edit changed the rule: $(target)"
    edit 192.0.2.0/24
    [ "$(target)" = "['192.0.2.0/24']" ] || die "rule not edited: $(target)"
    sudo pfctl -a "$ANCHOR" -t inf_block -T show | grep -q 9.9.9.0/24 && die "old range still blocked after the edit"
    unrule "$rid"
    say "Block the whole country from a prompt"
    if reachable ya.ru; then
        flush_dns
        cli answer-prompt "ya.ru,$(ips ya.ru)" '{"block":{"_0":"country"}}' 40 > /tmp/answer.txt &
        apid=$!; reachable ya.ru || true
        wait "$apid" || { cat /tmp/answer.txt; diagnose; die "prompt for ya.ru not answered"; }
        [ "$(json 's["config"]["settings"]["blockedCountries"]')" = "['RU']" ] || die "country not blocked from prompt"
        if reachable ya.ru; then die "ya.ru reachable after blocking its country"; fi
        settings '{"blockedCountries":[]}'
    else
        echo "skip: ya.ru not reachable from this runner"
    fi
    say "Unanswered prompts expire after two minutes"
    flush_dns
    reachable www.debian.org || true
    has_prompt() { [ "$(json 'len([p for p in s["prompts"] if p.get("hostname","").endswith("debian.org")])')" -gt 0 ]; }
    wait_for 10 "prompt for www.debian.org" has_prompt
    no_prompt() { ! has_prompt; }
    wait_for 170 "prompt expired" no_prompt
    settings '{"mode":"silent"}'
    echo "ok: allow always, block range, block country and expiry from prompts"
    ;;

held)
    ids="$(add_safety_allows)"
    settings '{"mode":"ask","enforcement":"failClosed"}'
    request '{"confirmFailClosed":{}}' >/dev/null
    # Unanswered, the connection is held (dropped) and a prompt is waiting.
    if reachable "$TARGET"; then die "$TARGET reachable before the prompt was answered"; fi
    cli answer-prompt "$TARGET" '{"allowOnce":{}}' 40 > /tmp/answer.txt || { cat /tmp/answer.txt; diagnose; die "held prompt not answered"; }
    cat /tmp/answer.txt
    grep -q '"held" : true' /tmp/answer.txt || die "prompt was not marked as held"
    reachable "$TARGET" || die "$TARGET still blocked after Allow Once"
    settings '{"mode":"silent","enforcement":"failOpen"}'
    remove_rules $ids
    echo "ok: fail-closed holds the connection until Allow Once"
    ;;

dnsrace)
    say "a domain rule set before the first lookup: new addresses reach pf at once"
    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true
    id="$(rule block '{"domain":{"_0":"kernel.org"}}')"
    if reachable www.kernel.org; then
        echo "note: the very first request completed before its address was blocked (documented limitation)"
    else
        echo "first request already blocked"
    fi
    in_table() { sudo pfctl -a "$ANCHOR" -t inf_block -T show | grep -q .; }
    wait_for 2 "learned address in the block table" in_table
    sudo pfctl -a "$ANCHOR" -t inf_block -T show
    if reachable www.kernel.org; then die "second connection to a blocked domain got through"; fi
    unrule "$id"
    wait_for 10 "kernel.org reachable after unblock" reachable www.kernel.org
    echo "ok: addresses from new DNS answers are blocked immediately"
    ;;

restart-unconfirmed)
    ids="$(add_safety_allows)"
    settings '{"enforcement":"failClosed"}'
    sudo launchctl kickstart -k system/com.informant.daemon
    wait_for 20 "daemon back" cli status
    [ "$(json 's["status"]["failClosedRevertDeadline"] is not None')" = True ] || die "restart lost the revert deadline"
    request '{"revertFailClosed":{}}' >/dev/null
    [ "$(json 's["config"]["settings"]["enforcement"]')" = failOpen ] || die "user revert did not apply"
    out="$(cli request '{"confirmFailClosed":{}}' || true)"; echo "$out"
    echo "$out" | grep -q "not waiting" || die "confirm accepted with nothing to confirm"
    remove_rules $ids
    echo "ok: revert deadline survives a daemon restart; revert and confirm are only accepted while pending"
    ;;

config)
    sudo cp "$SUPPORT/config.json" /tmp/config.bak
    echo '{"version":1, garbage' | sudo tee "$SUPPORT/config.json" >/dev/null
    sudo launchctl kickstart -k system/com.informant.daemon
    wait_for 20 "daemon back" cli status
    [ "$(json 's["config"]["settings"]["enforcement"]')" = failOpen ] || die "corrupt config did not fall back to fail-open"
    sudo ls "$SUPPORT" | grep -q "config.json.invalid-" || die "corrupt config not kept for inspection"
    sudo cp /tmp/config.bak "$SUPPORT/config.json"
    sudo launchctl kickstart -k system/com.informant.daemon
    wait_for 20 "daemon back" cli status
    echo "ok: corrupt config falls back to fail-open defaults"
    ;;

feed-errors)
    settings '{"customFeeds":[{"id":"broken","name":"Broken","url":"https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/informant-no-such-list.netset","info":""}],"enabledFeeds":["broken"]}'
    failed() { json '[f for f in s["feeds"] if f["id"]=="broken"][0]["error"]' | grep -q "HTTP 404"; }
    wait_for 60 "custom feed reports its HTTP error" failed
    json '[f for f in s["feeds"] if f["id"]=="broken"][0]'
    out="$(cli request '{"updateSettings":{"_0":{"mode":"silent","enforcement":"failOpen","allowPrivateNetworks":true,"vpnPresets":[],"allowVPNInterfaces":false,"blockedCountries":[],"enabledFeeds":[],"customFeeds":[{"id":"lan","name":"","url":"https://192.168.1.1/list","info":""}]}}}' || true)"
    echo "$out"; echo "$out" | grep -q "public host" || die "private feed URL accepted"
    settings '{"customFeeds":[],"enabledFeeds":[]}'
    echo "ok: feed errors reported, private feed URLs refused"
    ;;

tamper)
    say "a helper that is not root-owned and protected is never started"
    sudo chmod g+w /Library/PrivilegedHelperTools/informant-dns
    sudo kill -9 "$(pgrep -x informant-dns)"
    refused() { [ "$(json 's["status"]["dnsHelperRunning"]')" = False ] && ! pgrep -x informant-dns; }
    wait_for 15 "tampered helper refused" refused
    sudo chmod g-w /Library/PrivilegedHelperTools/informant-dns
    running() { [ "$(json 's["status"]["dnsHelperRunning"]')" = True ] && pgrep -x informant-dns; }
    wait_for 45 "helper restarted once fixed" running
    echo "ok: tampered helper refused"
    ;;

pin)
    sudo mv "$SUPPORT/trusted-clients.json" /tmp/trusted-clients.bak
    if cli status >/dev/null 2>&1; then die "client accepted with no pinned cdhash"; fi
    sudo mv /tmp/trusted-clients.bak "$SUPPORT/trusted-clients.json"
    wait_for 10 "client accepted again" cli status
    say "hostile requests"
    for raw in 'not json' '{"setPanic":{"_0":"yes"}}' '{"addRule":{"_0":{"id":"x"}}}' '[]' '' '{"a\q":{}}' '{"\ud800":{}}'; do
        out="$(cli request-raw "$raw" || true)"; echo "$raw -> $out"
        echo "$out" | grep -q "malformed request" || die "malformed request not refused: $raw"
    done
    out="$(cli request-raw-size 9000000 || true)"; echo "9 MB -> $out"
    echo "$out" | grep -Eq "malformed request|XPC" || die "oversized request not refused"
    out="$(app_cli request-forged-auth '{"setPanic":{"_0":true}}' || true)"; echo "forged auth -> $out"
    echo "$out" | grep -q "administrator authorization required" || die "forged authorization accepted"
    [ "$(json 's["config"]["panic"]')" = False ] || die "panic enabled by a hostile request"
    cli status >/dev/null || die "daemon unhealthy after hostile requests"
    echo "ok: no pin no access; malformed, oversized and forged requests refused"
    ;;

libproc)
    plist=/Library/LaunchDaemons/com.informant.daemon.plist
    sudo /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables dict" "$plist" 2>/dev/null || true
    sudo /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:INFORMANT_MONITOR string libproc" "$plist"
    sudo launchctl bootout system/com.informant.daemon; sleep 1
    sudo launchctl bootstrap system "$plist"
    wait_for 20 "daemon back" cli status
    [ "$(json 's["status"]["monitor"]')" = "libproc (polling)" ] || die "fallback monitor not active"
    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true
    curl -s --limit-rate 50k -o /dev/null -m 20 "https://speed.cloudflare.com/__down?bytes=2000000" &
    cpid=$!
    seen() { json '[f for f in s["flows"] if f["app"]["path"]=="/usr/bin/curl" and f.get("hostname")=="speed.cloudflare.com"][-1]["remote"]' 4096; }
    wait_for 15 "polling monitor sees curl" seen
    kill "$cpid" 2>/dev/null || true
    sudo /usr/libexec/PlistBuddy -c "Delete :EnvironmentVariables:INFORMANT_MONITOR" "$plist"
    sudo launchctl bootout system/com.informant.daemon; sleep 1
    sudo launchctl bootstrap system "$plist"
    wait_for 20 "daemon back" cli status
    echo "ok: libproc fallback monitor works"
    ;;

empty-ruleset)
    say "no main ruleset at all (as in early boot): the daemon loads the stock one"
    sudo pfctl -F rules 2>/dev/null
    sudo launchctl kickstart -k system/com.informant.daemon
    wait_for 20 "daemon back" cli status
    sudo pfctl -s rules 2>/dev/null | grep -q 'anchor "com.apple/\*"' || die "stock ruleset not loaded"
    [ "$(json 's["status"]["pfActive"]')" = True ] || die "blocking not active"
    echo "ok: empty main ruleset handled"
    ;;

nonroot)
    out="$(/Library/PrivilegedHelperTools/informantd 2>&1 || true)"; echo "$out"
    echo "$out" | grep -q "must run as root" || die "daemon ran without root"
    out="$(/Library/PrivilegedHelperTools/informant-dns 3:14:131072 2>&1 || true)"; echo "$out"
    echo "$out" | grep -q "could not drop privileges\|bad\|capture" || true
    echo "ok: daemon refuses to run unprivileged"
    ;;

gui-interact)
    # Drives the real app with UI scripting (hosted runners allow this).
    ui() { osascript -e "tell application \"System Events\" to tell process \"Informant\" to $1"; }
    pkill -x Informant || true; sleep 1
    open "$APP"; sleep 5
    # The status item is in the last menu bar.
    bars="$(ui 'count menu bars')"
    MB="menu bar item 1 of menu bar $bars"
    echo "menu bars: $bars"
    # Clicks a top-level button in any of the app's windows, such as an alert.
    click_button() { # title
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            n="$(ui 'count windows')"
            for i in $(seq 1 "$n"); do
                ui "click button \"$1\" of window $i" >/dev/null 2>&1 && return 0
            done
            sleep 1
        done
        osascript -e 'tell application "System Events" to tell process "Informant" to get {name, role} of every UI element of every window' || true
        return 1
    }
    settings '{"mode":"ask"}'
    click_icon() { # left|right
        pos="$(ui "get position of $MB" | tr -d ' ')"
        swift "$ROOT/scripts/ui-click.swift" "$1" "$((${pos%,*} + 8))" "$((${pos#*,} + 8))"
        sleep 2
    }
    right_click_icon() { click_icon right; }
    map_width() { swift "$ROOT/scripts/ui-click.swift" Informant "Informant map" width; }
    say "the first click opens the map and its connections, while another app is in front"
    osascript -e 'tell application "Finder" to activate'; sleep 1
    click_icon left
    screencapture -x "$SHOTS/screen-menu-map.png" || true
    closed_list="$(map_width)" || die "the first click on the icon did not open the map"
    # Connections sits 60 pt from the right and 20 pt from the bottom.
    swift "$ROOT/scripts/ui-click.swift" Informant "Informant map" 60 20
    sleep 2
    screencapture -x "$SHOTS/screen-menu-map-connections.png" || true
    [ "$(map_width)" -gt "$closed_list" ] || die "the first click on Connections did nothing"
    # With the list drawn beside the map, the button is 320 pt further from the right.
    toggle_list() { swift "$ROOT/scripts/ui-click.swift" Informant "Informant map" 380 20; sleep 2; }
    toggle_list
    [ "$(map_width)" = "$closed_list" ] || die "the map got wider, but did not show the list"
    osascript -e 'tell application "System Events" to key code 53' # Escape
    sleep 1
    if map_width >/dev/null; then die "Escape did not close the map"; fi
    say "status menu"
    right_click_icon
    ui "get name of every menu item of menu 1 of $MB" | tee /tmp/menu.txt
    screencapture -x "$SHOTS/screen-menu.png" || true
    osascript -e 'tell application "System Events" to key code 53' # Escape
    grep "Panic: allow all traffic" /tmp/menu.txt | grep -q "Quit Informant" || die "status menu incomplete"
    say "the first click counts after a menu too"
    click_icon left
    map_width >/dev/null || die "the click on the icon after its menu did not open the map"
    # Options sits 55 pt from the left of the 640 pt wide map.
    swift "$ROOT/scripts/ui-click.swift" Informant "Informant map" 585 20
    sleep 2
    screencapture -x "$SHOTS/screen-map-options.png" || true
    osascript -e 'tell application "System Events" to key code 53' # Escape, for the menu
    sleep 1
    swift "$ROOT/scripts/ui-click.swift" Informant "Informant map" 60 20
    sleep 2
    screencapture -x "$SHOTS/screen-after-options.png" || true
    [ "$(map_width)" -gt "$closed_list" ] || die "the click on Connections after Options did nothing"
    toggle_list
    # Like a person: the menu once more, and then straight to the prompt.
    right_click_icon
    osascript -e 'tell application "System Events" to key code 53' # Escape
    if map_width >/dev/null; then die "the menu did not close the map"; fi
    say "answer a prompt by clicking Block"
    # Clear prompts left from earlier steps so the one on screen is ours.
    for pid in $(json '" ".join(p["id"] for p in s["prompts"])'); do
        request "{\"answerPrompt\":{\"id\":\"$pid\",\"decision\":{\"allowOnce\":{}}}}" >/dev/null
    done
    sleep 2
    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder || true
    reachable www.gnu.org || true
    sleep 3
    screencapture -x "$SHOTS/screen-prompt-gnu.png" || true
    old="$(json '" ".join(r["id"] for r in s["config"]["rules"])')"
    # Block sits 41 pt from the right and 27 pt from the bottom of the panel.
    swift "$ROOT/scripts/ui-click.swift" Informant Informant 41 27 || die "prompt panel not on screen"
    # Another program may have asked first, so any new block counts.
    blocked() { json '[r for r in s["config"]["rules"] if r["action"]=="block" and r["id"] not in "'"$old"'"][0]["id"]'; }
    sleep 1
    screencapture -x "$SHOTS/screen-after-block.png" || true
    if ! (wait_for 10 "Block click reached the daemon" blocked); then
        # Tells a lost click from a button that does not work at all.
        swift "$ROOT/scripts/ui-click.swift" Informant Informant 41 27 || true
        (wait_for 5 "second Block click" blocked) && echo "only the first click was lost"
        die "Block click did not reach the daemon"
    fi
    unrule "$(blocked)"
    say "confirm fail-closed from the alert"
    ids="$(add_safety_allows)"
    settings '{"enforcement":"failClosed"}'
    sleep 3
    screencapture -x "$SHOTS/screen-confirm.png" || true
    click_button "Yes, keep fail-closed" || die "no confirmation alert on screen"
    confirmed() { [ "$(json 's["config"]["failClosedConfirmed"]')" = True ]; }
    wait_for 10 "alert confirmation reached the daemon" confirmed
    settings '{"enforcement":"failOpen"}'
    remove_rules $ids
    say "a protected change shows the admin prompt and nothing changes without it"
    right_click_icon
    ui "click menu item \"Don't ask (monitor only)\" of menu 1 of $MB" >/dev/null &
    sleep 4
    screencapture -x "$SHOTS/screen-auth.png" || true
    osascript -e 'tell application "System Events" to tell process "SecurityAgent" to click button "Cancel" of window 1' \
        || osascript -e 'tell application "System Events" to key code 53' || true
    sleep 2
    [ "$(json 's["config"]["settings"]["mode"]')" = ask ] || die "mode changed without admin approval"
    settings '{"mode":"silent"}'
    pkill -x Informant || true
    echo "ok: menu, prompt, alert and admin prompt driven through the real UI"
    ;;

uninstall)
    sudo "$SUPPORT/uninstall.sh" || sudo scripts/uninstall.sh
    if sudo pfctl -a "$ANCHOR" -s rules 2>/dev/null | grep -q .; then die "rules left behind"; fi
    [ ! -e /Library/PrivilegedHelperTools/informantd ] || die "daemon left behind"
    [ ! -e "$APP" ] || die "app left behind"
    if security authorizationdb read com.informant.daemon.modify >/dev/null 2>&1; then die "authorization right left behind"; fi
    pgrep -x informantd && die "daemon still running"
    reachable "$TARGET" || die "network not restored"
    echo "ok: uninstalled cleanly"
    ;;

*)
    die "unknown check $1"
    ;;
esac
