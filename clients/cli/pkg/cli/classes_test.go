package cli

import (
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
)

// commandClass classifies each runnable Go CLI command for draining the host
// CLI into a thin client of forged (clients/cli/README.md, phase C0).
// Later phases delete rows as commands move into forged, forge-guest or
// sw-machined; G5 runs once classes (b), (c) and (e) are empty.
type commandClass string

const (
	// (a) Sends an Intent or reads a View through forged.
	classDaemon commandClass = "a"
	// (b) Changes state or reads domain state on a host without forged.
	classHostDirect commandClass = "b"
	// (c) Guest only; moved to cli/cmd/forge-guest in P6.
	classGuestOnly commandClass = "c"
	// (d) Local by design; stays in the thin CLI.
	classLocal commandClass = "d"
	// (e) Runtime owned; moves to cli/cmd/sw-machined in P5.
	classRuntime commandClass = "e"
)

// Ratchet ceilings on the three classes that must drain to zero before G5.
// Lower each ceiling as phases P1-P8 delete rows; never raise them.
const (
	maxHostDirectCommands = 0
	maxGuestOnlyCommands  = 0
	maxRuntimeCommands    = 0
)

var commandClasses = map[string]commandClass{
	"access":                              classDaemon,
	"access grant":                        classDaemon,
	"access list":                         classDaemon,
	"access revoke":                       classDaemon,
	"accounts":                            classDaemon,
	"accounts check":                      classDaemon,
	"accounts login":                      classDaemon,
	"accounts remove":                     classDaemon,
	"accounts set":                        classDaemon,
	"admin bundle install":                classDaemon,
	"admin bundle lock":                   classLocal,
	"admin bundle outdated":               classLocal,
	"admin bundle rollback":               classDaemon,
	"admin bundle search":                 classLocal,
	"admin bundle sign":                   classLocal,
	"admin bundle signer add":             classLocal,
	"admin bundle signer list":            classLocal,
	"admin bundle signer remove":          classLocal,
	"admin bundle update":                 classDaemon,
	"admin claim assert":                  classDaemon,
	"admin claim list":                    classDaemon,
	"admin claim retract":                 classDaemon,
	"admin ingress attach":                classDaemon,
	"admin ingress detach":                classDaemon,
	"admin seat arm-unattended":           classLocal,
	"admin seat grant":                    classDaemon,
	"admin seat list":                     classDaemon,
	"admin seat lockdown":                 classDaemon,
	"admin seat pair":                     classDaemon,
	"admin seat redeem":                   classDaemon,
	"admin seat revoke":                   classDaemon,
	"admin uninstall":                     classLocal,
	"agent grant":                         classDaemon,
	"agent setup":                         classLocal,
	"artifacts get":                       classDaemon,
	"artifacts ls":                        classDaemon,
	"artifacts materialize":               classDaemon,
	"artifacts publish":                   classDaemon,
	"artifacts retire":                    classDaemon,
	"attach":                              classDaemon,
	"auth login":                          classDaemon,
	"auth setup":                          classDaemon,
	"auth status":                         classDaemon,
	"auth sync":                           classDaemon,
	"aws login":                           classDaemon,
	"aws session":                         classDaemon,
	"aws sync":                            classDaemon,
	"completion":                          classLocal,
	"compute brief":                       classDaemon,
	"config explain":                      classLocal,
	"config schema":                       classLocal,
	"config show":                         classLocal,
	"config validate":                     classLocal,
	"connect":                             classDaemon,
	"context create":                      classLocal,
	"context list":                        classLocal,
	"context status":                      classLocal,
	"context use":                         classLocal,
	"daemon compact":                      classLocal,
	"daemon enroll":                       classDaemon,
	"daemon install":                      classLocal,
	"daemon peers":                        classDaemon,
	"daemon repair":                       classLocal,
	"daemon revoke":                       classDaemon,
	"daemon status":                       classDaemon,
	"daemon uninstall":                    classLocal,
	"dashboard":                           classDaemon,
	"dev down":                            classLocal,
	"dev exec":                            classLocal,
	"dev fanout":                          classLocal,
	"dev gc":                              classLocal,
	"dev matrix":                          classLocal,
	"dev pull-branch":                     classLocal,
	"dev push":                            classLocal,
	"dev reset":                           classLocal,
	"dev run":                             classLocal,
	"dev snapshot refresh":                classLocal,
	"dev status":                          classLocal,
	"dev sync":                            classLocal,
	"dev up":                              classLocal,
	"devices status":                      classDaemon,
	"doctor":                              classDaemon,
	"down":                                classDaemon,
	"env diff":                            classDaemon,
	"env down":                            classDaemon,
	"env up":                              classDaemon,
	"exec":                                classDaemon,
	"fanout":                              classDaemon,
	"fleet":                               classDaemon,
	"fleet adopt":                         classDaemon,
	"fleet approve":                       classDaemon,
	"fleet converge":                      classDaemon,
	"fleet decisions":                     classDaemon,
	"fleet quarantine":                    classDaemon,
	"fleet sleep":                         classDaemon,
	"fleet snooze":                        classDaemon,
	"fleet wake":                          classDaemon,
	"fs artifacts get":                    classDaemon,
	"fs artifacts ls":                     classDaemon,
	"fs artifacts materialize":            classDaemon,
	"fs artifacts publish":                classDaemon,
	"fs artifacts retire":                 classDaemon,
	"fs capsule":                          classDaemon,
	"fs eval":                             classDaemon,
	"fs ls":                               classDaemon,
	"fs outline":                          classDaemon,
	"fs patch":                            classDaemon,
	"fs read":                             classDaemon,
	"fs run":                              classDaemon,
	"fs search":                           classDaemon,
	"fs sync":                             classDaemon,
	"fs transfer cancel":                  classDaemon,
	"fs transfer ls":                      classDaemon,
	"fs transfer resume":                  classDaemon,
	"fs transfer show":                    classDaemon,
	"fs write":                            classDaemon,
	"gateway start":                       classDaemon,
	"gateway status":                      classDaemon,
	"gateway stop":                        classDaemon,
	"generations":                         classDaemon,
	"host artifacts fetch":                classDaemon,
	"host artifacts serve":                classDaemon,
	"host artifacts status":               classDaemon,
	"host desktop":                        classLocal,
	"host mirror serve":                   classDaemon,
	"host mirror status":                  classDaemon,
	"host resources":                      classDaemon,
	"host setup":                          classDaemon,
	"host sync-agent-tools":               classLocal,
	"host tailscale-reauth":               classDaemon,
	"ingress":                             classDaemon,
	"ingress attach":                      classDaemon,
	"ingress bind":                        classDaemon,
	"ingress bindings":                    classDaemon,
	"ingress detach":                      classDaemon,
	"ingress grant":                       classDaemon,
	"ingress grant-revoke":                classDaemon,
	"ingress grants":                      classDaemon,
	"ingress list":                        classDaemon,
	"ingress listeners":                   classDaemon,
	"ingress persona":                     classDaemon,
	"ingress persona-clear":               classDaemon,
	"ingress personas":                    classDaemon,
	"ingress pin":                         classDaemon,
	"ingress rebind":                      classDaemon,
	"ingress revoke":                      classDaemon,
	"ingress share":                       classDaemon,
	"ingress shares":                      classDaemon,
	"ingress status":                      classDaemon,
	"ingress unbind":                      classDaemon,
	"ingress unpin":                       classDaemon,
	"ingress url":                         classDaemon,
	"ingress witness":                     classDaemon,
	"init":                                classLocal,
	"internal host-role":                  classLocal,
	"internal promote-release-manifest":   classLocal,
	"internal promote-suite-catalog":      classLocal,
	"internal verify-release-binary":      classLocal,
	"internal verify-release-guest-agent": classLocal,
	"internal verify-release-manifest":    classLocal,
	"internal verify-suite-catalog":       classLocal,
	"internal write-release-manifest":     classLocal,
	"internal write-suite-catalog":        classLocal,
	"logs":                                classDaemon,
	"machine base history":                classDaemon,
	"machine base rollback":               classDaemon,
	"machine base status":                 classDaemon,
	"machine checkpoint create":           classDaemon,
	"machine checkpoint retire":           classDaemon,
	"machine component":                   classDaemon,
	"machine cp":                          classDaemon,
	"machine create":                      classDaemon,
	"machine destroy":                     classDaemon,
	"machine detach":                      classDaemon,
	"machine detail":                      classDaemon,
	"machine diagnose":                    classDaemon,
	"machine enroll":                      classDaemon,
	"machine facts":                       classDaemon,
	"machine fork":                        classDaemon,
	"machine forward":                     classDaemon,
	"machine inspect":                     classDaemon,
	"machine kill":                        classDaemon,
	"machine list":                        classDaemon,
	"machine open":                        classDaemon,
	"machine provision":                   classDaemon,
	"machine proxy install":               classDaemon,
	"machine proxy status":                classDaemon,
	"machine proxy uninstall":             classDaemon,
	"machine proxy write-routes":          classDaemon,
	"machine refresh":                     classDaemon,
	"machine resize":                      classDaemon,
	"machine revert":                      classDaemon,
	"machine service":                     classDaemon,
	"machine show":                        classDaemon,
	"machine ssh-config":                  classLocal,
	"machine ssh-proxy":                   classDaemon,
	"machine stop":                        classDaemon,
	"machine sync-agent-tools":            classDaemon,
	"machine sync-cli":                    classDaemon,
	"machine sync-docs":                   classDaemon,
	"machine sync-repo":                   classDaemon,
	"machine title":                       classDaemon,
	"machine top":                         classDaemon,
	"machine url":                         classDaemon,
	"machine verify-isolation":            classDaemon,
	"machine wait":                        classDaemon,
	"machine wake":                        classDaemon,
	"machine workspace":                   classDaemon,
	"mcp call":                            classDaemon,
	"mcp evidence":                        classDaemon,
	"mcp read":                            classDaemon,
	"mcp serve":                           classDaemon,
	"mobile down":                         classDaemon,
	"mobile pool plan":                    classLocal,
	"mobile pull-apk":                     classDaemon,
	"mobile snapshot":                     classDaemon,
	"mobile status":                       classDaemon,
	"mobile up":                           classDaemon,
	"network setup":                       classDaemon,
	"offload advise":                      classDaemon,
	"offload down":                        classLocal,
	"offload overlay":                     classDaemon,
	"offload run":                         classDaemon,
	"offload status":                      classLocal,
	"open":                                classDaemon,
	"operation abandon":                   classDaemon,
	"operation answer":                    classDaemon,
	"operation cancel":                    classDaemon,
	"operation export":                    classDaemon,
	"operation follow":                    classDaemon,
	"operation list":                      classDaemon,
	"operation migrate":                   classDaemon,
	"operation queue":                     classDaemon,
	"operation resume":                    classDaemon,
	"operation steer":                     classDaemon,
	"operation undo":                      classDaemon,
	"ownership":                           classDaemon,
	"ownership resolve":                   classDaemon,
	"pipelines":                           classDaemon,
	"pool":                                classDaemon,
	"pool borrow":                         classDaemon,
	"pool fill":                           classDaemon,
	"pool list":                           classDaemon,
	"pool return":                         classDaemon,
	"provider add":                        classLocal,
	"provider allowance":                  classDaemon,
	"provider bench":                      classLocal,
	"provider bench history":              classLocal,
	"provider conform":                    classLocal,
	"provider install":                    classDaemon,
	"provider list":                       classDaemon,
	"provider lock":                       classLocal,
	"provider new":                        classLocal,
	"provider outdated":                   classLocal,
	"provider rollback":                   classDaemon,
	"provider search":                     classLocal,
	"provider setup":                      classLocal,
	"provider sign":                       classLocal,
	"provider signer add":                 classLocal,
	"provider signer list":                classLocal,
	"provider signer remove":              classLocal,
	"provider update":                     classDaemon,
	"readiness":                           classDaemon,
	"rollback":                            classLocal,
	"run":                                 classDaemon,
	"secrets bind":                        classDaemon,
	"secrets bindings":                    classDaemon,
	"secrets check":                       classDaemon,
	"secrets providers":                   classDaemon,
	"secrets providers add":               classDaemon,
	"secrets providers items":             classDaemon,
	"secrets providers remove":            classDaemon,
	"secrets run":                         classDaemon,
	"secrets store":                       classDaemon,
	"secrets sync":                        classDaemon,
	"secrets test":                        classDaemon,
	"secrets unbind":                      classDaemon,
	"sh":                                  classDaemon,
	"skills generate":                     classLocal,
	"skills install":                      classLocal,
	"skills lint":                         classLocal,
	"skills list":                         classLocal,
	"skills status":                       classLocal,
	"skills sync":                         classLocal,
	"skills uninstall":                    classLocal,
	"status":                              classDaemon,
	"transfer cancel":                     classDaemon,
	"transfer ls":                         classDaemon,
	"transfer resume":                     classDaemon,
	"transfer show":                       classDaemon,
	"up":                                  classDaemon,
	"update":                              classLocal,
	"update finalize-privileged":          classLocal,
	"version":                             classLocal,
	"view":                                classDaemon,
	"vpn connect":                         classDaemon,
	"vpn default":                         classDaemon,
	"vpn delete":                          classDaemon,
	"vpn disconnect":                      classDaemon,
	"vpn discover":                        classDaemon,
	"vpn domains add":                     classDaemon,
	"vpn domains list":                    classDaemon,
	"vpn domains rm":                      classDaemon,
	"vpn gateway reconcile":               classDaemon,
	"vpn gateway status":                  classDaemon,
	"vpn gateway test":                    classDaemon,
	"vpn gateway use":                     classDaemon,
	"vpn gateway verify":                  classDaemon,
	"vpn import":                          classDaemon,
	"vpn list":                            classDaemon,
	"vpn login":                           classDaemon,
	"vpn multi-helper install":            classLocal,
	"vpn multi-helper status":             classLocal,
	"vpn multi-helper uninstall":          classLocal,
	"vpn multi-start":                     classLocal,
	"vpn packs":                           classDaemon,
	"vpn setup":                           classDaemon,
	"vpn share off":                       classDaemon,
	"vpn share on":                        classDaemon,
	"vpn share verify":                    classDaemon,
	"vpn status":                          classDaemon,
	"vpn uplink create":                   classLocal,
	"vpn uplink list":                     classLocal,
	"vpn uplink revoke":                   classLocal,
}

func collectCommandPaths(root *cobra.Command, out map[string]bool) {
	walkCommands(root, func(cmd *cobra.Command) {
		if cmd == root || !cmd.Runnable() || cmd.Annotations[helpGroupAnnotation] == "true" {
			return
		}
		path := strings.TrimPrefix(cmd.CommandPath(), "sw ")
		out[path] = true
	})
}

// TestCommandClasses holds every runnable command path in the host and guest trees
// to its recorded class and refuses any new class (b), (c) or (e) command.
func TestCommandClasses(t *testing.T) {
	actual := map[string]bool{}
	collectCommandPaths(NewRootCommand(Dependencies{Role: role.Host}), actual)

	var missing []string
	for path := range actual {
		if _, ok := commandClasses[path]; ok {
			continue
		}
		if sub, isAdmin := strings.CutPrefix(path, "admin "); isAdmin {
			if _, ok := commandClasses[sub]; ok {
				continue
			}
		}
		missing = append(missing, path)
	}
	sort.Strings(missing)
	for _, path := range missing {
		t.Errorf("unclassified command %q: route new host commands through forged (class a) or classify local commands (class d) in classes_test.go; do not add class b, c or e commands", path)
	}

	var stale []string
	for path := range commandClasses {
		if !actual[path] {
			stale = append(stale, path)
		}
	}
	sort.Strings(stale)
	for _, path := range stale {
		t.Errorf("deleted command %q is still listed in commandClasses: remove its row and lower the class ceiling", path)
	}

	counts := map[commandClass]int{}
	for path, cls := range commandClasses {
		switch cls {
		case classDaemon, classHostDirect, classGuestOnly, classLocal, classRuntime:
			counts[cls]++
		default:
			t.Errorf("command %q has unknown class %q", path, cls)
		}
	}

	if counts[classHostDirect] > maxHostDirectCommands {
		t.Errorf("class (b) host-direct commands grew to %d (max %d): new host commands must go through forged", counts[classHostDirect], maxHostDirectCommands)
	}
	if counts[classGuestOnly] > maxGuestOnlyCommands {
		t.Errorf("class (c) guest-only commands grew to %d (max %d): do not add guest commands to the host CLI", counts[classGuestOnly], maxGuestOnlyCommands)
	}
	if counts[classRuntime] > maxRuntimeCommands {
		t.Errorf("class (e) runtime commands grew to %d (max %d): runtime commands belong in sw-machined", counts[classRuntime], maxRuntimeCommands)
	}

	t.Logf("command classes: total=%d a(daemon)=%d b(host-direct)=%d c(guest)=%d d(local)=%d e(runtime)=%d",
		len(actual), counts[classDaemon], counts[classHostDirect], counts[classGuestOnly], counts[classLocal], counts[classRuntime])
}
