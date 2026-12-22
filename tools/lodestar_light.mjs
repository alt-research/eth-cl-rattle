// Lodestar's light client, following one node through its Beacon API:
//
//     docker run --rm --network host -e LODESTAR_PRESET=minimal \
//         -v $PWD/tools/lodestar_light.mjs:/usr/app/packages/cli/light.mjs \
//         --entrypoint node ethpandaops/lodestar:unstable packages/cli/light.mjs URL ROOT SLOTS
//
// It takes the config and the genesis from the node, checks the starting point at ROOT
// against that root, and then takes the node's best updates and its latest finality and
// optimistic updates, once a slot, for SLOTS slots. Each check is the one of Lodestar's
// own light client. It prints what it knows after each slot and ends with 1 at the first
// update that it refuses. LODESTAR_PRESET has to be the node's preset.

import {getClient} from "@lodestar/api";
import {chainConfigFromJson, createBeaconConfig} from "@lodestar/config";
import {computeSyncPeriodAtSlot} from "@lodestar/state-transition";
import {LightclientSpec, validateLightClientBootstrap} from "@lodestar/state-transition/light-client";
import {ssz} from "@lodestar/types";
import {fromHex, toRootHex} from "@lodestar/utils";

const [url, rootHex, slotsText] = process.argv.slice(2);
if (!url || !rootHex) {
  console.error("usage: light.mjs URL ROOT [SLOTS]");
  process.exit(2);
}
const slots = Number(slotsText ?? 64);

const json = async (path) => (await (await fetch(url + path)).json()).data;
const spec = await json("/eth/v1/config/spec");
const config = chainConfigFromJson(spec);
const genesis = await json("/eth/v1/beacon/genesis");
const beaconConfig = createBeaconConfig(config, fromHex(genesis.genesis_validators_root));
const api = getClient({baseUrl: url}, {config: beaconConfig});
const secondsPerSlot = Number(spec.SECONDS_PER_SLOT ?? Number(spec.SLOT_DURATION_MS) / 1000);
const slotNow = () => Math.floor((Date.now() / 1000 - Number(genesis.genesis_time)) / secondsPerSlot);

const bootstrap = (await api.lightclient.getLightClientBootstrap({blockRoot: rootHex})).value();
validateLightClientBootstrap(beaconConfig, fromHex(rootHex), bootstrap);
const client = new LightclientSpec(beaconConfig, {}, bootstrap);

const rootOf = (header) => toRootHex(ssz.phase0.BeaconBlockHeader.hashTreeRoot(header.beacon));
const show = (what) => {
  const {finalizedHeader, optimisticHeader} = client.store;
  console.log(
    `${slotNow()} ${what}: final ${finalizedHeader.beacon.slot} ${rootOf(finalizedHeader)}, ` +
      `signed ${optimisticHeader.beacon.slot} ${rootOf(optimisticHeader)}`
  );
};
show(`started at ${bootstrap.header.beacon.slot}`);

let taken = 0;
try {
  for (let i = 0; i < slots; i++) {
    const slot = slotNow();
    const known = computeSyncPeriodAtSlot(client.store.finalizedHeader.beacon.slot);
    const current = computeSyncPeriodAtSlot(slot);
    if (known < current || !client.store.nextSyncCommittee) {
      const count = current - known + 1;
      const updates = (await api.lightclient.getLightClientUpdatesByRange({startPeriod: known, count})).value();
      let used = 0;
      for (const update of updates) {
        // The store keeps the committees of two periods. An update signed by an older one
        // can't be checked any more, and Lodestar's own client doesn't ask for it.
        const signer = computeSyncPeriodAtSlot(update.signatureSlot);
        if (!client.store.syncCommittees.has(signer)) continue;
        client.onUpdate(slot, update);
        taken++;
        used++;
      }
      show(`${used} of ${updates.length} best updates from period ${known}`);
    }
    const finality = await api.lightclient.getLightClientFinalityUpdate();
    if (finality.ok) {
      client.onFinalityUpdate(slot, finality.value());
      taken++;
    }
    const optimistic = await api.lightclient.getLightClientOptimisticUpdate();
    if (optimistic.ok) {
      client.onOptimisticUpdate(slot, optimistic.value());
      taken++;
    }
    show("latest updates");
    await new Promise((resolve) => setTimeout(resolve, secondsPerSlot * 1000));
  }
} catch (error) {
  console.log(`refused: ${error.message ?? error}`);
  process.exit(1);
}
console.log(`${taken} updates taken`);
