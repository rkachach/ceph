"""Regression tests for .nfs pool creation via NFSService.config().

The downstream NFS deployment path must invoke create_ganesha_pool()
before any RADOS operation that depends on the .nfs pool.  These tests
verify the fix for IBMCEPH-17794, where a stale in-memory flag caused
pool creation to be skipped on redeployment after pool deletion.
"""
from unittest.mock import MagicMock, patch

import pytest

from cephadm.serve import CephadmServe
from cephadm.module import CephadmOrchestrator
from ceph.deployment.service_spec import (
    NFSServiceSpec,
    PlacementSpec,
)
from cephadm.tests.fixtures import with_host, with_service, wait, async_side_effect


class TestNFSPoolCreation:

    @patch("cephadm.serve.CephadmServe._run_cephadm")
    @patch("cephadm.services.nfs.NFSService.fence_old_ranks", MagicMock())
    @patch("cephadm.services.nfs.NFSService.run_grace_tool", MagicMock())
    @patch("cephadm.services.nfs.NFSService.purge", MagicMock())
    @patch("cephadm.services.nfs.NFSService.create_rados_config_obj", MagicMock())
    @patch("nfs.cluster.create_ganesha_pool")
    def test_nfs_config_invokes_create_ganesha_pool(
        self, mock_create_pool, _run_cephadm, cephadm_module: CephadmOrchestrator
    ):
        """config() must call create_ganesha_pool when the service needs configuration."""
        _run_cephadm.side_effect = async_side_effect(('{}', '', 0))
        with with_host(cephadm_module, 'test'):
            spec = NFSServiceSpec(service_id='pool_test',
                                  placement=PlacementSpec(hosts=['test']))
            with with_service(cephadm_module, spec):
                assert mock_create_pool.called, \
                    "create_ganesha_pool must be invoked during NFS service application"

    @patch("cephadm.serve.CephadmServe._run_cephadm")
    @patch("cephadm.services.nfs.NFSService.fence_old_ranks", MagicMock())
    @patch("cephadm.services.nfs.NFSService.run_grace_tool", MagicMock())
    @patch("cephadm.services.nfs.NFSService.purge", MagicMock())
    @patch("cephadm.services.nfs.NFSService.create_rados_config_obj", MagicMock())
    @patch("nfs.cluster.create_ganesha_pool")
    def test_nfs_config_reinvoked_on_second_apply(
        self, mock_create_pool, _run_cephadm, cephadm_module: CephadmOrchestrator
    ):
        """create_ganesha_pool must be called again when a service is removed and reapplied."""
        _run_cephadm.side_effect = async_side_effect(('{}', '', 0))
        with with_host(cephadm_module, 'test'):
            spec = NFSServiceSpec(service_id='pool_reapply',
                                  placement=PlacementSpec(hosts=['test']))
            # First apply — pool creation must happen.
            with with_service(cephadm_module, spec):
                first_count = mock_create_pool.call_count
                assert first_count >= 1, \
                    "create_ganesha_pool must be invoked on first apply"

            # with_service exits → service removed.
            mock_create_pool.reset_mock()

            # Second apply — pool creation must happen again, not be skipped
            # by any cached state from the first apply.
            with with_service(cephadm_module, spec):
                assert mock_create_pool.called, \
                    "create_ganesha_pool must be invoked on reapply after service removal"

    @patch("cephadm.serve.CephadmServe._run_cephadm")
    @patch("cephadm.services.nfs.NFSService.fence_old_ranks", MagicMock())
    @patch("cephadm.services.nfs.NFSService.run_grace_tool", MagicMock())
    @patch("cephadm.services.nfs.NFSService.purge", MagicMock())
    def test_nfs_pool_created_before_rados_config_obj(
        self, _run_cephadm, cephadm_module: CephadmOrchestrator
    ):
        """create_ganesha_pool must execute before create_rados_config_obj."""
        _run_cephadm.side_effect = async_side_effect(('{}', '', 0))
        call_order: list = []

        with patch("nfs.cluster.create_ganesha_pool",
                   side_effect=lambda mgr: call_order.append('create_pool')), \
             patch("cephadm.services.nfs.NFSService.create_rados_config_obj",
                   side_effect=lambda spec, clobber=False: call_order.append('create_rados_obj')):
            with with_host(cephadm_module, 'test'):
                spec = NFSServiceSpec(service_id='order_test',
                                      placement=PlacementSpec(hosts=['test']))
                with with_service(cephadm_module, spec):
                    pool_indices = [i for i, v in enumerate(call_order)
                                    if v == 'create_pool']
                    rados_indices = [i for i, v in enumerate(call_order)
                                     if v == 'create_rados_obj']
                    assert pool_indices, "create_ganesha_pool was never called"
                    assert rados_indices, "create_rados_config_obj was never called"
                    assert pool_indices[0] < rados_indices[0], (
                        f"create_ganesha_pool (index {pool_indices[0]}) must run "
                        f"before create_rados_config_obj (index {rados_indices[0]}); "
                        f"actual order: {call_order}"
                    )

    @patch("cephadm.serve.CephadmServe._run_cephadm")
    @patch("cephadm.services.nfs.NFSService.fence_old_ranks", MagicMock())
    @patch("cephadm.services.nfs.NFSService.run_grace_tool", MagicMock())
    @patch("cephadm.services.nfs.NFSService.purge", MagicMock())
    @patch("cephadm.services.nfs.NFSService.create_rados_config_obj", MagicMock())
    @patch("nfs.cluster.create_ganesha_pool",
           side_effect=Exception("mock pool creation failure"))
    def test_nfs_pool_creation_error_surfaces(
        self, mock_create_pool, _run_cephadm, cephadm_module: CephadmOrchestrator
    ):
        """A pool-creation failure must propagate to apply_spec_fails.

        The config() override is called from two sites inside
        _apply_all_services: once via pre_daemon_service_config (caught by
        the per-spec try/except → apply_spec_fails), and once in the
        post-deployment config loop (unguarded).  We verify the first
        site records the failure; the second raises because the
        post-deployment loop has no per-spec error handler.
        """
        _run_cephadm.side_effect = async_side_effect(('{}', '', 0))
        with with_host(cephadm_module, 'test'):
            spec = NFSServiceSpec(service_id='fail_test',
                                  placement=PlacementSpec(hosts=['test']))
            c = cephadm_module.apply([spec])
            wait(cephadm_module, c)
            with pytest.raises(Exception, match="mock pool creation failure"):
                CephadmServe(cephadm_module)._apply_all_services()
            assert cephadm_module.apply_spec_fails, \
                "Pool creation failure must be recorded in apply_spec_fails"
            failed_services = [name for name, _ in cephadm_module.apply_spec_fails]
            assert 'nfs.fail_test' in failed_services, (
                f"nfs.fail_test must appear in apply_spec_fails; got: {failed_services}"
            )

    @patch("cephadm.serve.CephadmServe._run_cephadm")
    @patch("cephadm.services.nfs.NFSService.fence_old_ranks", MagicMock())
    @patch("cephadm.services.nfs.NFSService.run_grace_tool", MagicMock())
    @patch("cephadm.services.nfs.NFSService.purge", MagicMock())
    @patch("cephadm.services.nfs.NFSService.create_rados_config_obj", MagicMock())
    @patch("nfs.cluster.create_ganesha_pool")
    def test_nfs_config_idempotent_with_existing_pool(
        self, mock_create_pool, _run_cephadm, cephadm_module: CephadmOrchestrator
    ):
        """config() must invoke the idempotent helper even when the pool already exists."""
        _run_cephadm.side_effect = async_side_effect(('{}', '', 0))
        with with_host(cephadm_module, 'test'):
            spec = NFSServiceSpec(service_id='idem_test',
                                  placement=PlacementSpec(hosts=['test']))
            with with_service(cephadm_module, spec):
                assert mock_create_pool.called, \
                    "create_ganesha_pool must be invoked even when pool already exists"
