#!/usr/bin/env bats
# debian/keel.postinst: an upgrade sets the overlay's MTU live (keel#139)
#
# keel is replaced by a script on PATH that records its arguments and
# answers with a chosen exit code, so no test touches an interface. The
# #DEBHELPER# token stays a comment, as in the source package. DPKG_ROOT
# puts /etc/keel/secrets under the test's own directory. adduser is a
# script too, which records its arguments (the system users, keel#455).

setup() {
    POSTINST="$BATS_TEST_DIRNAME/../debian/keel.postinst"
    TMP="$(mktemp -d)"
    mkdir -p "$TMP/bin" "$TMP/root"
    export PATH="$TMP/bin:$PATH"
    export DPKG_ROOT="$TMP/root"
    fake_adduser 0
}

fake_adduser() {
    cat > "$TMP/bin/adduser" <<EOF2
#!/bin/sh
printf '%s\n' "\$*" >> "$TMP/adduser.argv"
exit $1
EOF2
    chmod +x "$TMP/bin/adduser"
}

@test "configure makes the system users of keel's units" {
    fake_keel 0
    run sh "$POSTINST" configure 0.23.176
    [ "$status" -eq 0 ]
    for user in _keel-relay _keel-invite _keel-members _keel-vip; do
        grep -qx -- "--system --group --no-create-home --home /nonexistent --quiet $user" \
            "$TMP/adduser.argv"
    done
    [ "$(wc -l < "$TMP/adduser.argv")" -eq 4 ]
}

@test "a user adduser refuses fails the configure" {
    fake_keel 0
    fake_adduser 1
    run sh "$POSTINST" configure 0.23.176
    [ "$status" -ne 0 ]
    [ ! -e "$TMP/keel.argv" ]
}

@test "abort-upgrade makes no user" {
    fake_keel 0
    run sh "$POSTINST" abort-upgrade
    [ "$status" -eq 0 ]
    [ ! -e "$TMP/adduser.argv" ]
}

teardown() {
    rm -rf "$TMP"
}

fake_keel() {
    cat > "$TMP/bin/keel" <<EOF2
#!/bin/sh
printf '%s\n' "\$*" >> "$TMP/keel.argv"
exit $1
EOF2
    chmod +x "$TMP/bin/keel"
}

@test "configure runs keel network mtu" {
    fake_keel 0
    run sh "$POSTINST" configure 0.23.13
    [ "$status" -eq 0 ]
    [ "$(cat "$TMP/keel.argv")" = "network mtu" ]
}

@test "a failure is said and never fails the upgrade" {
    fake_keel 16
    run sh "$POSTINST" configure 0.23.13
    [ "$status" -eq 0 ]
    [[ "$output" == *"keel spec apply --system sets it"* ]]
}

@test "other actions run nothing" {
    fake_keel 0
    run sh "$POSTINST" abort-upgrade
    [ "$status" -eq 0 ]
    [ ! -e "$TMP/keel.argv" ]
}

@test "configure makes /etc/keel/secrets root only" {
    fake_keel 0
    run sh "$POSTINST" configure 0.23.13
    [ "$status" -eq 0 ]
    [ "$(stat -c %a "$TMP/root/etc/keel/secrets")" = "700" ]
}

@test "a secrets directory that exists is left as it is" {
    fake_keel 0
    mkdir -p "$TMP/root/etc/keel/secrets"
    chmod 0750 "$TMP/root/etc/keel/secrets"
    run sh "$POSTINST" configure 0.23.13
    [ "$status" -eq 0 ]
    [ "$(stat -c %a "$TMP/root/etc/keel/secrets")" = "750" ]
}

@test "a relay of the old console screen is adopted (0092)" {
    fake_keel 0
    mkdir -p "$TMP/root/etc/postfix"
    : > "$TMP/root/etc/postfix/sasl_passwd"
    run sh "$POSTINST" configure 0.23.173
    [ "$status" -eq 0 ]
    grep -qx "mail adopt --root $TMP/root" "$TMP/keel.argv"
}

@test "no old relay, no adopt" {
    fake_keel 0
    run sh "$POSTINST" configure 0.23.173
    [ "$status" -eq 0 ]
    ! grep -q "mail adopt" "$TMP/keel.argv"
}

@test "a failed adopt is said and never fails the upgrade" {
    fake_keel 16
    mkdir -p "$TMP/root/etc/postfix"
    : > "$TMP/root/etc/postfix/sasl_passwd"
    run sh "$POSTINST" configure 0.23.173
    [ "$status" -eq 0 ]
    [[ "$output" == *"run keel mail adopt"* ]]
}
