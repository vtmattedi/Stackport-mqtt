# NightMare profile (sourced by setup-roles.sh nightmare). Safe to run repeatedly: ctrl
# fails on "already exists", which is ignored, so existing roles and rules stay as they are.
#
# nmnw (legacy, global topics): fully trusted access to every topic (`#`), including
#   Control/*. Live devices still publish on legacy unprefixed, device-rooted topics, so this
#   role must stay until every device has moved to namespaced topics. Never edited here
#   beyond its original rules.
# nm-backend (namespaced topics): publish, subscribe and receive on `nm/#`, the root of the
#   namespaced topics `nm/<namespace>/...`. The NightMare backend user holds nm-backend
#   next to nmnw during the migration (nmnw covers the legacy `#`), and nm-backend alone
#   afterwards.
#
# Per-namespace roles `nm-<ns>` (publish/subscribe/receive on `nm/<ns>/#`) are not created
# here: the backend creates them through the admin API with a token restricted to
# prefix=nm-,topics=nm/ (see the NightMare profile documentation).
#
# `#` does not match $-prefixed topics, so the Dynamic Security admin channel ($CONTROL)
# and $SYS stay reserved for every role below.

grant_all() { # role topic
  ctrl createRole "$1" || true
  for acl in publishClientSend publishClientReceive subscribePattern unsubscribePattern; do
    ctrl addRoleACL "$1" "$acl" "$2" allow || true
  done
}

grant_all nmnw '#'
grant_all nm-backend 'nm/#'

for role in nmnw nm-backend; do
  echo "Role $role:"
  ctrl getRole "$role"
done
