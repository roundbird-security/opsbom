# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-42: legacy RPC daemons, rpcbind and rpc.statd; NFS server state and NFS mounts in /proc/mounts
c_U-42() {
  local legacy="rpc.cmsd rpc.ttdbserverd sadmind rpc.rusersd rpc.walld rpc.sprayd rpc.rstatd rpc.nisd rpc.rexd rpc.pcnfsd rpc.ypupdated rpc.rquotad kcms_server cachefsd"
  if svc_on "" "$legacy" "" || inetd_on rusersd walld sprayd rstatd rexd ttdbserverd cmsd; then res FAIL "Legacy RPC services are running"; return; fi
  local nfs=""; { nfs_server_on || grep -q nfs /proc/mounts 2>/dev/null; } && nfs=1
  # rpcbind and rpc.statd (NFS locking) are needed while NFS is in use
  if svc_on "rpcbind.service rpcbind.socket rpc-statd.service" "rpcbind rpc.statd" "tcp/111"; then
    if [ -n "$nfs" ]; then res MANUAL "rpcbind or rpc.statd runs with NFS in use; confirm they are required"; return; fi
    res FAIL "rpcbind or rpc.statd is running without NFS"; return
  fi
  none_found "No unnecessary RPC service"
}

