export interface NFSBackend {
  hostname: string;
  ip: string;
  port?: number;
  monitoring_port?: number;
  status?: string;
}

export type NFSHostPattern = string | { pattern: string; pattern_type?: string };

export interface NFSClusterPlacement {
  hosts?: string[];
  count?: number;
  label?: string;
  host_pattern?: NFSHostPattern;
}

export interface NFSCluster {
  name: string;
  virtual_ip: string | null;
  port?: number;
  monitor_port?: number;
  monitoring_port?: number;
  rdma_port?: number;
  backend: NFSBackend[];
  deployment_type?: string;
  ingress_mode?: string;
  placement?: NFSClusterPlacement;
  enable_rdma?: boolean;
  enable_nfsv3?: boolean;
  error?: string;
}

export type NFSClusterStatus = 'Active' | 'Degraded' | 'Stopped' | 'Unknown';

/** Shared by cluster list tags and resource overview status icons. */
export const NFS_CLUSTER_STATUS_MAP: Record<
  NFSClusterStatus,
  { class: string; status: 'success' | 'warning' | 'danger' | 'info-circle' }
> = {
  Active: { class: 'tag-success', status: 'success' },
  Degraded: { class: 'tag-warning', status: 'warning' },
  Stopped: { class: 'tag-danger', status: 'danger' },
  Unknown: { class: 'tag-dark', status: 'info-circle' }
};

/**
 * Derives the cluster status from its backend daemons.
 * - Unknown  : no backend daemons reported
 * - Active   : every daemon is in 'running' state
 * - Degraded : at least one (but not all) daemon is running
 * - Stopped  : no daemon is running
 */
export function getClusterStatus(backends: NFSBackend[] = []): NFSClusterStatus {
  if (!backends.length) {
    return 'Unknown';
  }
  const running = backends.filter((b) => b.status?.toLowerCase() === 'running').length;
  if (running === backends.length) {
    return 'Active';
  }
  if (running > 0) {
    return 'Degraded';
  }
  return 'Stopped';
}

export interface NFSBwIopConfig {
  cluster_id?: string;
  qos_type?: string;
  max_export_write_bw?: number;
  max_export_read_bw?: number;
  max_client_write_bw?: number;
  max_client_read_bw?: number;
  max_export_combined_bw?: number;
  max_client_combined_bw?: number;
  disable_qos?: boolean;
  enable_qos?: boolean;
  enable_bw_control?: boolean;
  combined_rw_bw_control?: boolean;
  pseudo_path?: string;
  max_export_iops?: number;
  max_client_iops?: number;
  disable_ops?: boolean;
  enable_ops?: boolean;
  disable_qos_ops?: boolean;
  enable_iops_control?: boolean;
}

export enum QOSType {
  PerShare = 'PerShare',
  PerClient = 'PerClient',
  PerSharePerClient = 'PerShare_PerClient'
}

export interface QOSTypeItem {
  key: string;
  value: string;
  help: string;
}

export interface BwTypeItem {
  value: string;
  help: string;
}

export enum NFS_TYPE {
  export = 'export',
  cluster = 'cluster'
}

export enum RateLimitType {
  Bandwidth = 'bandwidth',
  Iops = 'iops'
}
