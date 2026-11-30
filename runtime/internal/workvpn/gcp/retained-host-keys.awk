# This dedicated gateway retains one disk and one SSH identity across VM recreation.
# Keep every other guest-agent setting and comment.
/^[[:space:]]*\[InstanceSetup\][[:space:]]*([#;].*)?$/ {
    in_setup = 1
    found = 1
    print
    print "set_host_keys = false"
    next
}
/^[[:space:]]*\[/ { in_setup = 0 }
in_setup && /^[[:space:]]*set_host_keys[[:space:]]*=/ { next }
{ print }
END {
    if (!found) {
        print ""
        print "[InstanceSetup]"
        print "set_host_keys = false"
    }
}
