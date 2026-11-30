# shellcheck shell=sh
# Forge toolchain environment for processes that do not start through bash
# startup files: forge exec, sh -lc, and the subprocesses they spawn. It puts
# ~/.local/bin, mise shims, the SDKMAN default JDK and Maven, pnpm's and
# bun's bin directories on PATH. Shims select the checkout's declared version.
# Keep an environment already selected by mise exec or activation intact.
export MISE_DATA_DIR="${MISE_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/mise}"
if [ ! -d "$MISE_DATA_DIR/installs" ] && [ -d /opt/somewhere/mise/installs ]; then
  MISE_DATA_DIR=/opt/somewhere/mise
fi
if [ -z "${__MISE_DIFF:-}" ] && [ -d "$MISE_DATA_DIR/shims" ]; then
  case ":$PATH:" in *":$MISE_DATA_DIR/shims:"*) ;; *) PATH="$MISE_DATA_DIR/shims:$PATH" ;; esac
fi
if [ -z "${JAVA_HOME:-}" ] && [ -x "$HOME/.sdkman/candidates/java/current/bin/java" ]; then
  JAVA_HOME="$HOME/.sdkman/candidates/java/current"
  export JAVA_HOME
fi
for forge_dir in "${JAVA_HOME:+$JAVA_HOME/bin}" "$HOME/.sdkman/candidates/maven/current/bin" \
  "$HOME/.local/share/pnpm" "$HOME/.bun/bin" "$HOME/.local/bin"; do
  if [ -z "$forge_dir" ] || [ ! -d "$forge_dir" ]; then continue; fi
  case ":$PATH:" in *":$forge_dir:"*) ;; *) PATH="$forge_dir:$PATH" ;; esac
done
unset forge_dir
export PATH
