#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE signalled activation that failed is reported as failed everywhere.

The stage gate reads the version-bits state of one block, the block at the
optional height. If the deployment is not ACTIVE for that block the stage has
failed on this chain for good. The version-bits machine under it has no
timeout (start-up requires NO_TIMEOUT), so signalling in a later period would
take it to LOCKED_IN and ACTIVE. This test signals one period too late and
checks that from the decision block on:

  - getqsaveinfo says "failed" and no stage applies;
  - getdeploymentinfo reports qsave as not active, with bip9 status "failed";
  - getblocktemplate lists "qsave" neither in "rules" nor in "vbavailable";
  - the node's own templates and mined blocks no longer set the bit.

Before the decision block the late signalling is shown as it is (the bit is
set and the state moves to "locked_in" for the blocks below the optional
height): until the decision block nothing has failed.
"""
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

PERIOD = 144
OPTIONAL_HEIGHT = 432
MANDATORY_HEIGHT = 450
NO_SIGNAL_VERSION = 0x20000000
QSAVE_BIT = 27
ARGS = [
    "-qsaveactivation=signalled",
    f"-vbparams=qsave:0:9223372036854775807:{OPTIONAL_HEIGHT}",
    f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
    f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
]


class QSAVEFailedActivationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.rpc_timeout = 240
        # Periods 0 (defined) and 1 (started): no signalling.
        self.extra_args = [ARGS + [f"-blockversion={NO_SIGNAL_VERSION}"]]

    def qsave_dep(self, blockhash=None):
        node = self.nodes[0]
        info = node.getdeploymentinfo(blockhash) if blockhash else node.getdeploymentinfo()
        return info["deployments"]["qsave"]

    def signals(self, blockhash):
        return bool(self.nodes[0].getblockheader(blockhash)["version"] & (1 << QSAVE_BIT))

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, 2 * PERIOD - 1, sync_fun=self.no_op)  # heights 1..287
        dep = self.qsave_dep()
        assert_equal(dep["bip9"]["status"], "started")
        assert_equal(dep["bip9"]["status_next"], "started")  # the deciding period did not lock in

        self.log.info("Period 2 signals, one period too late for the gate")
        self.restart_node(0, ARGS)
        late = self.generate(node, PERIOD - 1, sync_fun=self.no_op)  # heights 288..430
        assert self.signals(late[-1])
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert tmpl["version"] & (1 << QSAVE_BIT)
        assert "qsave" in tmpl["vbavailable"]
        assert_equal(node.getqsaveinfo()["activation"]["status"], "undecided")

        self.log.info("The tip is the block below the optional height: the next block is the decision block")
        tip431 = self.generate(node, 1, sync_fun=self.no_op)[0]  # height 431
        assert_equal(node.getblockcount(), OPTIONAL_HEIGHT - 1)
        assert self.signals(tip431)
        dep = self.qsave_dep()
        # The block at 431 is below the decision block; the next one is not.
        assert_equal(dep["bip9"]["status"], "started")
        assert_equal(dep["bip9"]["status_next"], "failed")
        assert_equal(dep["active"], False)
        assert "height" not in dep
        info = node.getqsaveinfo()
        assert_equal(info["activation"]["status"], "failed")
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert not tmpl["version"] & (1 << QSAVE_BIT)
        assert "qsave" not in tmpl["vbavailable"]
        assert "qsave" not in tmpl["rules"]

        self.log.info("One more period and a block: version bits alone would now say active")
        mined = self.generate(node, PERIOD + 1, sync_fun=self.no_op)  # heights 432..576
        assert_equal(node.getblockcount(), 4 * PERIOD)
        assert not any(self.signals(h) for h in mined)
        info = node.getqsaveinfo()
        assert_equal(info["activation"]["status"], "failed")
        assert_equal(info["optional_spend_active"], False)
        assert_equal(info["mandatory_active"], False)
        dep = self.qsave_dep()
        assert_equal(dep["active"], False)
        assert "height" not in dep
        assert_equal(dep["bip9"]["status"], "failed")
        assert_equal(dep["bip9"]["status_next"], "failed")
        assert_equal(dep["bip9"]["since"], OPTIONAL_HEIGHT)
        assert "statistics" not in dep["bip9"]
        assert "bit" not in dep["bip9"]
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert "qsave" not in tmpl["rules"]
        assert "qsave" not in tmpl["vbavailable"]
        assert not tmpl["version"] & (1 << QSAVE_BIT)
        assert_equal(tmpl["qsave"]["mandatory"], False)

        self.log.info("Asked at an earlier block, the answer is the one of that block")
        dep = self.qsave_dep(late[0])  # height 288, the first signalling block
        assert_equal(dep["bip9"]["status"], "started")
        dep = self.qsave_dep(mined[0])  # height 432, the decision block
        assert_equal(dep["bip9"]["status"], "failed")
        assert_equal(dep["bip9"]["since"], OPTIONAL_HEIGHT)

        self.log.info("After a restart the answers are the same")
        self.restart_node(0, ARGS)
        dep = self.qsave_dep()
        assert_equal(dep["active"], False)
        assert_equal(dep["bip9"]["status"], "failed")
        assert_equal(node.getqsaveinfo()["activation"]["status"], "failed")
        assert "qsave" not in node.getblocktemplate({"rules": ["segwit"]})["rules"]


if __name__ == '__main__':
    QSAVEFailedActivationTest(__file__).main()
