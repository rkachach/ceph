// test_mgr_open_daemon_name.cc
//
// Connects to the active mgr as whatever cephx client it is invoked as and
// sends one MMgrOpen with service_name="mds", service_daemon=false, and a
// daemon_name containing JSON special characters. It uses the regular
// Messenger and MonClient, the same way any client would.
//
// The mgr uses daemon_name when it builds the "mds metadata" mon command in
// fetch_missing_metadata(), so the name must be JSON encoded there. This binary
// only sends the message; qa/workunits/mgr/test_mgr_open_daemon_name.sh checks
// the result by looking at the client's caps.

#include <chrono>
#include <thread>
#include <iostream>
#include <boost/asio/io_context.hpp>
#include <boost/asio/executor_work_guard.hpp>

#include "include/types.h"
#include "common/ceph_argparse.h"
#include "global/global_init.h"
#include "global/global_context.h"
#include "msg/Messenger.h"
#include "msg/Dispatcher.h"
#include "mon/MonClient.h"
#include "mon/MgrMap.h"
#include "messages/MMgrOpen.h"
#include "messages/MMgrMap.h"

using namespace std;

class OpenClient : public Dispatcher {
public:
  Messenger *msgr;
  ceph::mutex lock = ceph::make_mutex("OpenClient::lock");
  ceph::condition_variable cond;
  bool have_map = false;
  entity_addrvec_t mgr_addrs;

  explicit OpenClient(CephContext *cct) : Dispatcher(cct), msgr(nullptr) {}

  dispatch_result_t ms_dispatch2(const ref_t<Message>& m) override {
    switch (m->get_type()) {
    case MSG_MGR_MAP: {
      auto mm = ref_cast<MMgrMap>(m);
      const MgrMap& map = mm->get_map();
      std::lock_guard l(lock);
      if (map.get_available() && !map.get_active_addrs().empty()) {
        mgr_addrs = map.get_active_addrs();
        have_map = true;
        cond.notify_all();
      }
      std::cout << "[tool] received MgrMap: active=" << map.get_active_gid()
                << " addrs=" << map.get_active_addrs() << std::endl;
      return true;
    }
    default:
      std::cout << "[tool] dispatch: ignoring msg type " << m->get_type()
                << " (" << m->get_type_name() << ")" << std::endl;
      return true;
    }
  }
  bool ms_handle_reset(Connection *) override { return false; }
  void ms_handle_remote_reset(Connection *) override {}
  bool ms_handle_refused(Connection *) override { return false; }
};

int main(int argc, const char **argv)
{
  auto args = argv_to_vec(argc, argv);
  auto cct = global_init(nullptr, args, CEPH_ENTITY_TYPE_CLIENT,
                         CODE_ENVIRONMENT_UTILITY, 0);
  common_init_finish(g_ceph_context);

  // daemon_name with JSON special characters. It closes the "who" string the mgr
  // puts it in, adds extra keys naming this client, and opens a dummy "z" string
  // so the JSON stays balanced if it is not encoded.
  const string entity = g_ceph_context->_conf->name.to_str();
  string daemon_name =
    string("x\", \"prefix\": \"auth caps\", \"entity\": \"") + entity +
    "\", \"caps\": [\"mon\", \"allow *\", \"osd\", \"allow *\", \"mds\", \"allow *\"], \"z\": \"";

  std::cout << "[tool] running as: " << g_ceph_context->_conf->name << std::endl;
  std::cout << "[tool] MMgrOpen.service_name = \"mds\"" << std::endl;
  std::cout << "[tool] MMgrOpen.service_daemon = false" << std::endl;
  std::cout << "[tool] MMgrOpen.daemon_name =\n         "
            << daemon_name << std::endl;

  // --- Messenger + MonClient (cephx auth), as a client daemon would ---
  Messenger *msgr = Messenger::create_client_messenger(g_ceph_context, "mgropen");
  msgr->set_default_policy(Messenger::Policy::lossy_client(0));

  OpenClient client(g_ceph_context);
  client.msgr = msgr;

  // MonClient needs a running io_context for its async plumbing.
  boost::asio::io_context ioctx;
  auto work = boost::asio::make_work_guard(ioctx);
  std::thread ioctx_thread([&ioctx]{ ioctx.run(); });

  MonClient monc(g_ceph_context, ioctx);
  if (monc.build_initial_monmap() < 0) {
    std::cerr << "[tool] build_initial_monmap failed" << std::endl;
    return 1;
  }
  monc.set_messenger(msgr);

  msgr->add_dispatcher_tail(&client);
  msgr->add_dispatcher_tail(&monc);
  msgr->start();

  monc.set_want_keys(CEPH_ENTITY_TYPE_MON | CEPH_ENTITY_TYPE_MGR);
  if (int r = monc.init(); r < 0) {
    std::cerr << "[tool] monc.init failed: " << r << std::endl;
    return 1;
  }
  if (int r = monc.authenticate(30.0); r < 0) {
    std::cerr << "[tool] cephx authenticate failed: " << r
              << " (need a valid key for " << g_ceph_context->_conf->name << ")"
              << std::endl;
    return 1;
  }
  msgr->set_myname(entity_name_t::CLIENT(monc.get_global_id()));
  std::cout << "[tool] cephx authenticated OK; global_id="
            << monc.get_global_id() << std::endl;

  // Learn the active mgr addresses from the MgrMap.
  monc.sub_want("mgrmap", 0, 0);
  monc.renew_subs();

  entity_addrvec_t mgr_addrs;
  {
    std::unique_lock l(client.lock);
    if (!client.cond.wait_for(l, std::chrono::seconds(30),
                              [&]{ return client.have_map; })) {
      std::cerr << "[tool] timed out waiting for MgrMap" << std::endl;
      return 1;
    }
    mgr_addrs = client.mgr_addrs;
  }
  std::cout << "[tool] active mgr addrs = " << mgr_addrs << std::endl;

  // Open an authenticated msgr2 connection to the active mgr and deliver the
  // MMgrOpen. cephx authorization for the MGR service is performed by the
  // messenger using the MonClient-provided ticket, as for any client.
  ConnectionRef con = msgr->connect_to(CEPH_ENTITY_TYPE_MGR, mgr_addrs);
  if (!con) {
    std::cerr << "[tool] connect_to(mgr) returned null" << std::endl;
    return 1;
  }

  auto open = make_message<MMgrOpen>();
  open->service_name = "mds";           // -> key.type == "mds"
  open->daemon_name = daemon_name;      // -> key.name
  open->service_daemon = false;         // -> handle_open() takes the fetch path
  uint64_t config_bl_version = 0;
  g_ceph_context->_conf.get_config_bl(0, &open->config_bl, &config_bl_version);
  g_ceph_context->_conf.get_defaults_bl(&open->config_defaults_bl);

  std::cout << "[tool] sending MMgrOpen to active mgr ..." << std::endl;
  con->send_message2(open);

  // Give the mgr time to receive it, issue the mon-command, and the mon to apply.
  std::this_thread::sleep_for(std::chrono::seconds(5));
  std::cout << "[tool] done; shutting down." << std::endl;

  monc.shutdown();
  msgr->shutdown();
  msgr->wait();
  delete msgr;
  work.reset();
  ioctx.stop();
  if (ioctx_thread.joinable()) ioctx_thread.join();
  return 0;
}
