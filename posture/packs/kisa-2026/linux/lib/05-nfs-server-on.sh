# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# nfs_server_on - NFS server unit, nfsd or rpc.mountd process, or tcp/2049
nfs_server_on() { svc_on "nfs-server.service nfs-kernel-server.service nfs.service" "nfsd rpc.mountd" "tcp/2049"; }
