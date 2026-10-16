from typing import List, Any, Tuple, Dict
from ..service_registry import register_cephadm_service
from cephadm.services.cephadmservice import CephadmService, DaemonDeployContext
import logging

logger = logging.getLogger(__name__)


@register_cephadm_service
class LokiService(CephadmService):
    TYPE = 'loki'
    DEFAULT_SERVICE_PORT = 3100

    def generate_config(
            self,
            deploy_ctx: DaemonDeployContext,
    ) -> Tuple[Dict[str, Any], List[str]]:
        daemon_spec = deploy_ctx.daemon_spec
        spec = deploy_ctx.service_spec
        assert self.TYPE == daemon_spec.daemon_type
        yml = self.mgr.template.render('services/loki.yml.j2')
        return {
            "files": {
                "loki.yml": yml
            }
        }, self.get_dependencies(self.mgr, spec, daemon_spec.daemon_type)
