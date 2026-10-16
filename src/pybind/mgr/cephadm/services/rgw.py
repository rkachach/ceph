from typing import TYPE_CHECKING
import errno
import random
import string
from typing import List, Optional, Dict, Any, Tuple, cast
from mgr_module import HandleCommandResult
from ceph.deployment.service_spec import IngressSpec, RGWSpec, ServiceSpec
from mgr_util import build_url
from orchestrator import OrchestratorError, DaemonDescription
from cephadm import utils
from ceph.cephadm.d3n_types import D3NCache, D3NCacheError, D3NCacheSpec, d3n_get_host_devs, d3n_paths
from cephadm.services.rgw_d3n import D3NDevicePlanner
from .service_registry import register_cephadm_service
from .cephadmservice import CephService, CephadmDaemonDeploySpec, DaemonDeployContext, RGW_PROFILE_RELEASE
import logging

logger = logging.getLogger(__name__)


if TYPE_CHECKING:
    from cephadm.module import CephadmOrchestrator


@register_cephadm_service
class RgwService(CephService):
    TYPE = 'rgw'

    @classmethod
    def _include_tls_dependencies(
            cls,
            spec: Optional[ServiceSpec],
            daemon_type: Optional[str] = None) -> bool:
        return daemon_type in (None, 'rgw') and super()._include_tls_dependencies(spec, daemon_type)

    def allow_colo(self) -> bool:
        return True

    def choose_next_action(
        self,
        scheduled_action: utils.Action,
        daemon_type: Optional[str],
        spec: Optional[ServiceSpec],
        curr_deps: List[str],
        last_deps: List[str],
        daemon: Optional[DaemonDescription] = None,
    ) -> utils.NextDaemonStep:
        step = super().choose_next_action(
            scheduled_action, daemon_type, spec, curr_deps, last_deps
        )
        # rgw_frontends can't be changed at runtime, so a reconfig
        # won't actually apply the new config. We need a full redeploy
        # to restart the daemon with the updated frontend settings.
        if step.action is utils.Action.RECONFIG:
            return utils.NextDaemonStep(utils.Action.REDEPLOY)
        return step

    @classmethod
    def _get_service_dependencies(
        cls,
        mgr: "CephadmOrchestrator",
        spec: Optional[ServiceSpec] = None,
        daemon_type: Optional[str] = None,
        hostname: Optional[str] = None,
    ) -> List[str]:

        if daemon_type == 'haproxy':
            # haproxy concentrator daemon. Deps are rgw daemons deployed on the same host
            # that we put in as the backend servers in the haproxy config
            assert spec is not None
            assert hostname is not None
            daemons = mgr.cache.get_daemons_by_service(spec.service_name())
            deps = []
            for d in daemons:
                if (
                    d.daemon_type == 'rgw'
                    and d.ports
                    and d.hostname == hostname
                ):
                    deps.extend([
                        str(d.name()),
                        d.ip or str(utils.resolve_ip(mgr.inventory.get_addr(str(d.hostname)))),
                        str(d.ports[0])
                    ])
            return sorted(deps)
        elif daemon_type and daemon_type != 'rgw':
            # we should only be getting rgw or concentrator daemons here
            raise OrchestratorError(
                f'RGWService was asked for deps for unexpected daemon type: {daemon_type}'
            )

        # if we're here, it's a normal rgw daemon
        deps = []
        # we keep the following deps calculation for backward compatibility
        # as old RGW specs use rgw_frontend_ssl_certificate instead of modern
        # ssl_cert/ssl_key fields
        rgw_spec = cast(RGWSpec, spec)
        ssl_cert = getattr(rgw_spec, 'rgw_frontend_ssl_certificate', None)
        if ssl_cert:
            if isinstance(ssl_cert, list):
                ssl_cert = '\n'.join(ssl_cert)
            deps.append(f'ssl-cert:{utils.config_hash(ssl_cert)}')

        # track frontend config so that changes to allow_port_reuse,
        # rgw_frontend_extra_args or frontend type trigger a redeploy
        if rgw_spec:
            frontend_parts = []
            if rgw_spec.rgw_frontend_type:
                frontend_parts.append(f'type={rgw_spec.rgw_frontend_type}')
            if rgw_spec.rgw_frontend_extra_args:
                frontend_parts.append(f'extra_args={rgw_spec.rgw_frontend_extra_args}')
            frontend_parts.append(f'allow_port_reuse={rgw_spec.allow_port_reuse}')
            deps.append(f'frontend:{utils.md5_hash(str(frontend_parts))}')

        # Reconfigure when the pushgateway address, interval, timeout, zone,
        # or elected daemon changes. Skip daemon status so a pushgateway
        # restart does not redeploy RGW.
        if getattr(rgw_spec, 'metrics_push_enabled', False):
            security_enabled, mgmt_gw_enabled, _ = mgr._get_security_config()
            deps.append(f'security_enabled:{security_enabled}')
            deps.append(f'metrics_push_interval:{rgw_spec.metrics_push_interval or 3600}')
            deps.append(f'metrics_push_timeout:{rgw_spec.metrics_push_timeout or 300}')
            deps.append(f'metrics_push_zone_name:{rgw_spec.rgw_zone or ""}')
            for dd in mgr.cache.get_daemons_by_type('pushgateway'):
                host = dd.ip or (
                    mgr.inventory.get_addr(dd.hostname) if dd.hostname else ''
                )
                port = dd.ports[0] if dd.ports else 9091
                deps.append(f'{dd.name()}:{host}:{port}')
            deps.append(f'mgmt_gw_enabled:{mgmt_gw_enabled}')
            elected = cls._elected_metrics_push_daemon(mgr, rgw_spec)
            if elected:
                deps.append(f'metrics_push_elected:{elected}')

        return sorted(deps)

    def per_host_daemon_type(self, spec: Optional[ServiceSpec] = None) -> Optional[str]:
        if spec:
            rgw_spec = cast(RGWSpec, spec)
            if getattr(rgw_spec, 'concentrator', None) == 'haproxy':
                # if we are doing a concentrator setup, we need to deploy one
                # haproxy daemon on each host that will receive RGW daemons
                return 'haproxy'
        return None

    def set_realm_zg_zone(self, spec: RGWSpec) -> None:
        assert self.TYPE == spec.service_type

        if spec.rgw_realm:
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': f"{utils.name_to_config_section('rgw')}.{spec.service_id}",
                'name': 'rgw_realm',
                'value': spec.rgw_realm,
            })
        if spec.rgw_zonegroup:
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': f"{utils.name_to_config_section('rgw')}.{spec.service_id}",
                'name': 'rgw_zonegroup',
                'value': spec.rgw_zonegroup,
            })
        if spec.rgw_zone:
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': f"{utils.name_to_config_section('rgw')}.{spec.service_id}",
                'name': 'rgw_zone',
                'value': spec.rgw_zone,
            })

    def config(self, spec: RGWSpec) -> None:  # type: ignore
        assert self.TYPE == spec.service_type

        # set rgw_realm rgw_zonegroup and rgw_zone, if present
        self.set_realm_zg_zone(spec)

        if spec.zonegroup_hostnames:
            san_list = spec.zonegroup_hostnames or []
            hostnames = san_list + [f"*.{h}" for h in san_list] if spec.wildcard_enabled else san_list

            # zonegroup modify requires explicit realm/zonegroup/zone identifiers.
            # on single-site deployments, these values may be unset, avoid calling.
            if not (spec.rgw_realm and spec.rgw_zonegroup and spec.rgw_zone):
                logger.warning(
                    f"Skipping 'rgw zonegroup modify' for {spec.service_name()}: "
                    "zonegroup_hostnames is set but rgw_realm/rgw_zonegroup/rgw_zone "
                    "were not provided in the spec."
                )
            else:
                zg_update_cmd = {
                    'prefix': 'rgw zonegroup modify',
                    'realm_name': spec.rgw_realm,
                    'zonegroup_name': spec.rgw_zonegroup,
                    'zone_name': spec.rgw_zone,
                    'hostnames': hostnames,
                }
                logger.debug(f'rgw cmd: {zg_update_cmd}')
                ret, out, err = self.mgr.check_mon_command(zg_update_cmd)

        # TODO: fail, if we don't have a spec
        logger.info('Saving service %s spec with placement %s' % (
            spec.service_name(), spec.placement.pretty_str()))
        self.mgr.spec_store.save(spec)
        self.mgr.trigger_connect_dashboard_rgw()

    def _compute_d3n_cache_for_daemon(
        self,
        daemon_spec: CephadmDaemonDeploySpec,
        spec: RGWSpec,
    ) -> Optional[D3NCache]:

        alloc = D3NDevicePlanner(self.mgr)
        d3n_raw = getattr(spec, 'd3n_cache', None)

        if not d3n_raw:
            return None

        try:
            d3n = D3NCacheSpec.from_json(d3n_raw)
        except D3NCacheError as e:
            raise OrchestratorError(str(e))

        host = daemon_spec.host
        if not host:
            raise OrchestratorError("missing host in daemon_spec")

        service_name = daemon_spec.service_name
        daemon_details = [
            dd for dd in self.mgr.cache.get_daemons_by_service(service_name)
            if dd.hostname == host
        ]

        fs_type, size_bytes, devs = d3n_get_host_devs(d3n, host)
        device = alloc.plan_device_for_daemon(service_name, host, devs, daemon_spec.daemon_id, daemon_details)

        logger.info(
            f"[D3N][alloc] service={service_name} host={host} daemon={daemon_spec.daemon_id} "
            f"chosen={device} used=? devs={devs}"

        )

        if daemon_spec.daemon_id:
            # warn if sharing is unavoidable
            alloc.warn_if_sharing_unavoidable(service_name, host, devs)

        mountpoint, cache_path = d3n_paths(self.mgr._cluster_fsid, device, daemon_spec.daemon_id)

        return D3NCache(
            device=device,
            filesystem=fs_type,
            size_bytes=size_bytes,
            mountpoint=mountpoint,
            cache_path=cache_path,
        )

    def prepare_create(
            self,
            deploy_ctx: DaemonDeployContext,
    ) -> CephadmDaemonDeploySpec:
        daemon_spec = deploy_ctx.daemon_spec
        if self.is_concentrator_daemon_spec(daemon_spec):
            return self.concentrator_prepare_create(daemon_spec)

        assert self.TYPE == daemon_spec.daemon_type
        super().prepare_certificates(daemon_spec)
        rgw_id, _ = daemon_spec.daemon_id, daemon_spec.host
        spec = cast(RGWSpec, self.mgr.spec_store[daemon_spec.service_name].spec)
        deploy_ctx.service_spec = spec

        keyring = self.get_keyring(rgw_id)

        if daemon_spec.ports:
            port = daemon_spec.ports[0]
        else:
            # this is a redeploy of older instance that doesn't have an explicitly
            # assigned port, in which case we can assume there is only 1 per host
            # and it matches the spec.
            ports = spec.get_port()
            if spec.ssl:
                port = ports[1] if len(ports) > 1 else ports[0]
            else:
                port = ports[0]

        if spec.ssl:

            legacy_pem = spec.rgw_frontend_ssl_certificate
            if legacy_pem and not spec.ssl_cert:
                if isinstance(legacy_pem, list):
                    pem = '\n'.join(legacy_pem)
                else:
                    pem = legacy_pem
            else:
                san_list = spec.zonegroup_hostnames or []
                custom_sans = san_list + [f"*.{h}" for h in san_list] if spec.wildcard_enabled else san_list
                tls_creds = self.get_certificates(daemon_spec, custom_sans=custom_sans)
                pem = f'{tls_creds.key.rstrip()}\n{tls_creds.cert.lstrip()}'

            rgw_cert_name = daemon_spec.name() if spec.generate_cert else spec.service_name()
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config-key set',
                'key': f'rgw/cert/{rgw_cert_name}',
                'val': pem,
            })

        # configure frontend
        args = []
        ftype = spec.rgw_frontend_type or "beast"

        # if an ssl_certificate arg was passed as part of rgw_frontend_extra_args
        # then we shouldn't add it automatically else the rgw won't start
        extra_ssl_cert_provided = any(
            arg.startswith("ssl_certificate=")
            for arg in (spec.rgw_frontend_extra_args or [])
        )

        if extra_ssl_cert_provided and spec.generate_cert:
            raise OrchestratorError("Cannot provide ssl_certificate in combination with generate_cert")

        # pick ip RGW should bind to
        ip_to_bind_to = ''
        if spec.only_bind_port_on_networks and spec.networks:
            assert daemon_spec.host is not None
            ip_to_bind_to = self.mgr.get_first_matching_network_ip(daemon_spec.host, spec) or ''
            if ip_to_bind_to:
                daemon_spec.port_ips = {str(port): ip_to_bind_to}
            else:
                logger.warning(
                    f'Failed to find ip in {spec.networks} for host {daemon_spec.host}. '
                    f'{daemon_spec.name()} will bind to all IPs'
                )
        elif daemon_spec.ip:
            ip_to_bind_to = daemon_spec.ip

        if ftype == 'beast':
            if spec.ssl:
                if ip_to_bind_to:
                    args.append(
                        f"ssl_endpoint={build_url(host=ip_to_bind_to, port=port).lstrip('/')}")
                else:
                    args.append(f"ssl_port={port}")
                if spec.generate_cert:
                    args.append(f"ssl_certificate=config://rgw/cert/{daemon_spec.name()}")
                elif not extra_ssl_cert_provided:
                    args.append(f"ssl_certificate=config://rgw/cert/{spec.service_name()}")
            else:
                if ip_to_bind_to:
                    args.append(f"endpoint={build_url(host=ip_to_bind_to, port=port).lstrip('/')}")
                else:
                    args.append(f"port={port}")
        elif ftype == 'civetweb':
            if spec.ssl:
                if ip_to_bind_to:
                    # note the 's' suffix on port
                    args.append(f"port={build_url(host=ip_to_bind_to, port=port).lstrip('/')}s")
                else:
                    args.append(f"port={port}s")  # note the 's' suffix on port
                if spec.generate_cert:
                    args.append(f"ssl_certificate=config://rgw/cert/{daemon_spec.name()}")
                elif not extra_ssl_cert_provided:
                    args.append(f"ssl_certificate=config://rgw/cert/{spec.service_name()}")
            else:
                if ip_to_bind_to:
                    args.append(f"port={build_url(host=ip_to_bind_to, port=port).lstrip('/')}")
                else:
                    args.append(f"port={port}")
        else:
            raise OrchestratorError(f'Invalid rgw_frontend_type parameter: {ftype}. Valid values are: beast, civetweb.')

        if spec.allow_port_reuse:
            args.append('so_reuseport=1')

        if spec.rgw_frontend_extra_args is not None:
            args.extend(spec.rgw_frontend_extra_args)

        frontend = f'{ftype} {" ".join(args)}'
        daemon_name = utils.name_to_config_section(daemon_spec.name())

        ret, out, err = self.mgr.check_mon_command({
            'prefix': 'config set',
            'who': daemon_name,
            'name': 'rgw_frontends',
            'value': frontend
        })

        if spec.rgw_user_counters_cache:
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': daemon_name,
                'name': 'rgw_user_counters_cache',
                'value': 'true',
            })
        if spec.rgw_bucket_counters_cache:
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': daemon_name,
                'name': 'rgw_bucket_counters_cache',
                'value': 'true',
            })

        if spec.rgw_user_counters_cache_size:
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': daemon_name,
                'name': 'rgw_user_counters_cache_size',
                'value': str(spec.rgw_user_counters_cache_size),
            })

        if spec.rgw_bucket_counters_cache_size:
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': daemon_name,
                'name': 'rgw_bucket_counters_cache_size',
                'value': str(spec.rgw_bucket_counters_cache_size),
            })

        if getattr(spec, 'disable_multisite_sync_traffic', None) is not None:
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': daemon_name,
                'name': 'rgw_run_sync_thread',
                'value': 'false' if spec.disable_multisite_sync_traffic else 'true',
            })

        qat_mode = spec.qat.get('compression') if spec.qat else None
        if qat_mode in ('sw', 'hw'):
            ret, out, err = self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': daemon_name,
                'name': 'qat_compressor_enabled',
                'value': 'true',
            })

        daemon_spec.keyring = keyring
        daemon_spec.final_config, daemon_spec.deps = self.generate_config(deploy_ctx)

        d3n_cache = daemon_spec.final_config.get('d3n_cache')

        if d3n_cache:
            try:
                d3n = D3NCache.from_json(d3n_cache)
            except D3NCacheError as e:
                raise OrchestratorError(str(e))

            cache_path = d3n.cache_path
            size = d3n.size_bytes

            self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': daemon_name,
                'name': 'rgw_d3n_l1_local_datacache_enabled',
                'value': 'true',
            })
            self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': daemon_name,
                'name': 'rgw_d3n_l1_datacache_persistent_path',
                'value': cache_path,
            })
            self.mgr.check_mon_command({
                'prefix': 'config set',
                'who': daemon_name,
                'name': 'rgw_d3n_l1_datacache_size',
                'value': str(size),
            })

        if spec.metrics_push_enabled:
            elected = self._elected_metrics_push_daemon(self.mgr, spec)
            pushgateway_url = self._get_pushgateway_url()
            zone_name = spec.rgw_zone or ''
            if elected and daemon_spec.name() == elected:
                if pushgateway_url:
                    metrics_push_config: Dict[str, Any] = {
                        'pushgateway_url': pushgateway_url,
                        'zone_name': zone_name,
                        'interval': spec.metrics_push_interval or 3600,
                        'timeout': spec.metrics_push_timeout or 300,
                    }
                    security_enabled, _, _ = self.mgr._get_security_config()
                    if security_enabled:
                        metrics_push_config['root_cert'] = self.mgr.cert_mgr.get_root_ca()
                        self.mgr.cert_mgr.register_self_signed_cert_key_pair(
                            spec.service_name(), 'metrics_push')
                        tls_pair = self.get_self_signed_certificates_with_label(
                            spec, daemon_spec, 'metrics_push')
                        metrics_push_config['client_cert'] = tls_pair.cert
                        metrics_push_config['client_key'] = tls_pair.key
                    daemon_spec.final_config['metrics_push'] = metrics_push_config
                else:
                    logger.warning(
                        f'{daemon_spec.name()}: metrics_push_enabled but no '
                        'pushgateway daemon found, skipping timer setup'
                    )
            elif elected:
                # Not the exporter. Pass the target so a previous exporter
                # can drop a stale group, and keep it on a handoff.
                if pushgateway_url:
                    daemon_spec.final_config['metrics_push_target'] = {
                        'pushgateway_url': pushgateway_url,
                        'zone_name': zone_name,
                    }
                logger.debug(
                    f'{daemon_spec.name()}: metrics push delegated to '
                    f'{elected}, skipping timer for this daemon'
                )
        else:
            # Feature is off. The host deletes the last pushed group.
            daemon_spec.final_config['metrics_push_cleanup'] = True

        return daemon_spec

    def is_concentrator_daemon_spec(self, daemon_spec: CephadmDaemonDeploySpec) -> bool:
        # rgw daemons themselves are not concentrators
        if daemon_spec.daemon_type == self.TYPE:
            return False

        rgw_spec = cast(RGWSpec, self.mgr.spec_store[daemon_spec.service_name].spec)
        concentrator_type = getattr(rgw_spec, 'concentrator', None)
        if daemon_spec.daemon_type != concentrator_type:
            raise OrchestratorError(
                f'RgwService prepare_create was asked to prepare daemon type of {daemon_spec.daemon_type} '
                f'which is not type "rgw" or the {rgw_spec.service_name()}\'s concentrator type (found type "{concentrator_type}")'
            )
        # if we got here, the daemon_spec type matches the service spec's concentrator type
        return True

    def concentrator_prepare_create(self, daemon_spec: CephadmDaemonDeploySpec) -> CephadmDaemonDeploySpec:
        rgw_spec = cast(RGWSpec, self.mgr.spec_store[daemon_spec.service_name].spec)
        if daemon_spec.daemon_type == 'haproxy':
            return self.haproxy_concentrator_prepare_create(
                daemon_spec,
                rgw_spec
            )
        raise OrchestratorError(
            f'Got unknown RGW concentrator type {daemon_spec.daemon_type} attempting to apply '
            f'the {rgw_spec.service_name()} service'
        )

    def haproxy_concentrator_prepare_create(
            self,
            daemon_spec: CephadmDaemonDeploySpec,
            rgw_spec: RGWSpec
    ) -> CephadmDaemonDeploySpec:
        ispec = IngressSpec(
            service_id='',
            backend_service=rgw_spec.service_name(),
            # not actually a "virtual" ip but this allows us to re-use
            # the existing ingress spec class when rendering the template
            virtual_ip=self.mgr.inventory.get_addr(daemon_spec.host),
            frontend_port=rgw_spec.concentrator_frontend_port,
            monitor_port=rgw_spec.concentrator_monitor_port,
        )

        # either find or create monitoring password
        pw_key = f'{daemon_spec.name()}/monitor_password'
        spec_password = getattr(rgw_spec, 'concentrator_monitor_password', None)
        password = self.mgr.get_store(pw_key)
        if not password and not spec_password:
            # no password in mon store or spec, generate one
            password = ''.join(random.choice(string.ascii_lowercase) for _ in range(8))
            self.mgr.set_store(pw_key, password)
        elif spec_password:
            # password is in spec. If spec and mon store mismatch, update mon store.
            # This covers the case of both the password not being in the mon store
            # and it being there but being different from what we found in the spec
            if password != spec_password:
                self.mgr.set_store(pw_key, spec_password)
            password = spec_password
        else:
            # Last case is password in mon store but not spec, at which point it is most
            # likely a previously generated random password and we should just leave it.
            # I know that means we don't actually need this else block but having it here
            # helps make it clear all cases are being covered
            pass

        # we want "servers" to be only the RGW daemons for this service deployed
        # on the same host as we are going to deploy this haproxy daemon
        daemons = self.mgr.cache.get_daemons_by_service(rgw_spec.service_name())
        servers = [
            {
                'name': d.name(),
                'ip': d.ip or utils.resolve_ip(self.mgr.inventory.get_addr(str(d.hostname))),
                'port': d.ports[0],
            } for d in daemons if d.daemon_type == 'rgw' and d.ports and d.hostname == daemon_spec.host
        ]
        v4v6_flag = "v4v6" if ispec.virtual_ip == "[::]" else ""
        haproxy_conf = self.mgr.template.render(
            'services/ingress/haproxy.cfg.j2',
            {
                'spec': ispec,
                'backend_spec': rgw_spec,
                'mode': 'tcp',
                'servers': servers,
                'user': rgw_spec.concentrator_monitor_user,
                'password': password,
                'ip': ispec.virtual_ip,
                'frontend_port': ispec.frontend_port,
                'monitor_port': daemon_spec.ports[1] if daemon_spec.ports else ispec.monitor_port,
                'monitor_ips': [ispec.virtual_ip],
                'local_host_ip': self.mgr.inventory.get_addr(daemon_spec.host),
                'default_server_opts': [],
                'health_check_interval': '2s',
                'v4v6_flag': v4v6_flag,
                'qat_support': False,
            }
        )
        config_files = {
            'files': {
                "haproxy.cfg": haproxy_conf,
            }
        }
        daemon_spec.final_config = config_files
        daemon_spec.deps = self.get_dependencies(self.mgr, rgw_spec, 'haproxy', daemon_spec.host)
        return daemon_spec

    @staticmethod
    def _elected_metrics_push_daemon(
        mgr: "CephadmOrchestrator",
        spec: RGWSpec,
    ) -> Optional[str]:
        daemons = sorted(
            mgr.cache.get_daemons_by_service(spec.service_name()),
            key=lambda d: d.name(),
        )
        return daemons[0].name() if daemons else None

    def _get_pushgateway_url(self) -> str:
        # Ignore daemon status. A pushgateway that is still starting would
        # otherwise leave the URL empty, and deps do not track status, so
        # the timer would never be installed.
        daemons = sorted(
            self.mgr.cache.get_daemons_by_type('pushgateway'),
            key=lambda d: d.name(),
        )
        for dd in daemons:
            if dd.hostname:
                port = dd.ports[0] if dd.ports else 9091
                host = dd.ip or self.mgr.inventory.get_addr(dd.hostname)
                security_enabled, _, _ = self.mgr._get_security_config()
                scheme = 'https' if security_enabled else 'http'
                return build_url(scheme=scheme, host=host, port=port)
        return ''

    def get_keyring(self, rgw_id: str) -> str:
        """
        SMB and NFS services embed librgw. If the RGW service capabilities are
        updated, verify whether the same changes are required for these
        services as well.
        """
        # a mon or osd from before the profile reads it as granting nothing.
        # require_osd_release only moves up once all of them are upgraded
        osdmap = self.mgr.get('osd_map')
        release = osdmap.get('require_osd_release', 'argonaut')
        if utils.ceph_release_to_major(release) >= RGW_PROFILE_RELEASE:
            caps = ['mon', 'profile rgw',
                    'mgr', 'profile rgw',
                    'osd', 'profile rgw']
        else:
            caps = ['mon', 'allow *',
                    'mgr', 'allow rw',
                    'osd', 'allow rwx tag rgw *=*']
        return self.get_keyring_with_caps(self.get_auth_entity(rgw_id), caps)

    def purge(self, service_name: str) -> None:
        self.mgr.check_mon_command({
            'prefix': 'config rm',
            'who': utils.name_to_config_section(service_name),
            'name': 'rgw_realm',
        })
        self.mgr.check_mon_command({
            'prefix': 'config rm',
            'who': utils.name_to_config_section(service_name),
            'name': 'rgw_zone',
        })
        self.mgr.check_mon_command({
            'prefix': 'config-key rm',
            'key': f'rgw/cert/{service_name}',
        })
        self.mgr.trigger_connect_dashboard_rgw()

    def post_remove(self, daemon: DaemonDescription, is_failed_deploy: bool) -> None:
        super().post_remove(daemon, is_failed_deploy=is_failed_deploy)
        self.mgr.check_mon_command({
            'prefix': 'config rm',
            'who': utils.name_to_config_section(daemon.name()),
            'name': 'rgw_frontends',
        })

        self.mgr.check_mon_command({
            'prefix': 'config rm',
            'who': utils.name_to_config_section(daemon.name()),
            'name': 'rgw_d3n_l1_local_datacache_enabled',
        })
        self.mgr.check_mon_command({
            'prefix': 'config rm',
            'who': utils.name_to_config_section(daemon.name()),
            'name': 'rgw_d3n_l1_datacache_persistent_path',
        })
        self.mgr.check_mon_command({
            'prefix': 'config rm',
            'who': utils.name_to_config_section(daemon.name()),
            'name': 'rgw_d3n_l1_datacache_size',
        })
        self.mgr.check_mon_command({
            'prefix': 'config rm',
            'who': utils.name_to_config_section(daemon.name()),
            'name': 'qat_compressor_enabled'
        })

        self.mgr.check_mon_command({
            'prefix': 'config-key rm',
            'key': f'rgw/cert/{daemon.name()}',
        })

        if daemon.hostname and daemon.service_name():
            svc_name = daemon.service_name()
            remaining = [
                d for d in self.mgr.cache.get_daemons_by_service(svc_name)
                if d.name() != daemon.name() and d.hostname == daemon.hostname
            ]
            if not remaining:
                self.mgr.cert_mgr.try_rm_self_signed_cert_key_pair(
                    svc_name, daemon.hostname, label='metrics_push')

    def ok_to_stop(
            self,
            daemon_ids: List[str],
            force: bool = False,
            known: Optional[List[str]] = None  # output argument
    ) -> HandleCommandResult:
        # if load balancer (ingress) is present block if only 1 daemon up otherwise ok
        # if no load balancer, warn if > 1 daemon, block if only 1 daemon
        def ingress_present() -> bool:
            running_ingress_daemons = [
                daemon for daemon in self.mgr.cache.get_daemons_by_type('ingress') if daemon.status == 1]
            running_haproxy_daemons = [
                daemon for daemon in running_ingress_daemons if daemon.daemon_type == 'haproxy']
            running_keepalived_daemons = [
                daemon for daemon in running_ingress_daemons if daemon.daemon_type == 'keepalived']
            # check that there is at least one haproxy and keepalived daemon running
            if running_haproxy_daemons and running_keepalived_daemons:
                return True
            return False

        # if only 1 rgw, alert user (this is not passable with --force)
        warn, warn_message = self._enough_daemons_to_stop(self.TYPE, daemon_ids, 'RGW', 1, True)
        if warn:
            return HandleCommandResult(-errno.EBUSY, '', warn_message)

        # if reached here, there is > 1 rgw daemon.
        # Say okay if load balancer present or force flag set
        if ingress_present() or force:
            return HandleCommandResult(0, warn_message, '')

        # if reached here, > 1 RGW daemon, no load balancer and no force flag.
        # Provide warning
        warn_message = "WARNING: Removing RGW daemons can cause clients to lose connectivity. "
        return HandleCommandResult(-errno.EBUSY, '', warn_message)

    def config_dashboard(self, daemon_descrs: List[DaemonDescription]) -> None:
        self.mgr.trigger_connect_dashboard_rgw()

    def generate_config(
            self,
            deploy_ctx: DaemonDeployContext,
    ) -> Tuple[Dict[str, Any], List[str]]:
        daemon_spec = deploy_ctx.daemon_spec
        svc_spec = cast(RGWSpec, self.mgr.spec_store[daemon_spec.service_name].spec)
        deploy_ctx.service_spec = svc_spec
        config, deps = super().generate_config(deploy_ctx)

        if hasattr(svc_spec, 'rgw_exit_timeout_secs') and svc_spec.rgw_exit_timeout_secs:
            config['rgw_exit_timeout_secs'] = svc_spec.rgw_exit_timeout_secs

        if svc_spec.qat:
            config['qat'] = svc_spec.qat

        d3n_cache = self._compute_d3n_cache_for_daemon(daemon_spec, svc_spec)
        if d3n_cache:
            config['d3n_cache'] = d3n_cache.to_json()

        return config, deps

    def get_active_ports(self, service_name: str) -> List[int]:
        """
        Fetch active RGW frontend ports by parsing config entries for a given service.
        """
        ports = set()
        daemons = self.mgr.cache.get_daemons_by_service(service_name)
        for d in daemons:
            who = f"client.{d.name()}"
            try:
                ret, out, err = self.mgr.check_mon_command({
                    'prefix': 'config get',
                    'who': who,
                    'name': 'rgw_frontends'
                })

                if ret == 0 and out:
                    logger.debug(f"who: {who}, out: {out}")
                    ports.update(self._extract_ports_from_frontend(out.strip()))
            except Exception as e:
                logger.warning(f"Failed to get the config details for {who}: {e}")
                continue

        return sorted(ports)

    def _extract_ports_from_frontend(self, frontend_str: str) -> set[int]:

        ports = set()
        for val in frontend_str.split():
            if val.startswith("port="):
                ports.add(int(val.split("=")[1]))

        return ports
