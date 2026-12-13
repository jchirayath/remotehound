# Connections

The Connections screen shows when each device was connected to RemoteHound and when it was not. All devices share one time axis, so you can tell one machine dropping from everything dropping at once.

## Reading the timeline

Choose the last **24 hours**, **7**, **30** or **90 days**. Each bar is one state:

- **Connected** (full height): the device's tunnel was up.
- **Unstable** (half height): several connections and drops too short to draw one by one. Point at it to see how many.
- **Not connected** (low bar): RemoteHound was running and the device was not connected.
- **Not recorded** (empty): nothing is known. The device was not enrolled yet, the time is past the retention setting, or RemoteHound itself was down.

Point at a bar, or tap it, to see its exact times.

## The figures

- **Uptime** is the connected share of the recorded time. Time that is not recorded is left out, so restarting RemoteHound does not lower it. It is rounded down: 100% means there was no gap at all.
- **Drops** counts how often the device went from connected to not connected.
- **Longest gap** is the longest single time it was not connected.

A device that was connected when RemoteHound restarted has five minutes to come back. If it does, the whole gap counts as not recorded. If it does not, it counts as not connected from the moment RemoteHound was running again.

## One device

Select a device to open its **Connections** tab: the same timeline, and every recorded connection with its duration, the address it came from, the client version and why it closed:

- **Connection closed**: the device or the network closed the tunnel, for example at shutdown.
- **Stopped answering**: the device vanished without closing the tunnel (sleep, power or network loss). RemoteHound notices after a few missed checks, so the recorded time can be a minute or two late.
- **Replaced by a new connection**: the device connected again before the old tunnel was gone. This is not a drop.
- **Asked to reconnect** or **Device disabled**: someone did it in RemoteHound.
- **RemoteHound restarted**: not the device's doing.

## How long it is kept

90 days by default. An admin changes it in **Settings → Logging and retention → Keep connection history for**. At most the newest 5,000 connections of a device are kept. Deleting a device deletes its history.

History starts when the server is first updated to a version that records it; earlier time shows as not recorded.

## Who can see it

Everyone who can see a device can see its connection history, viewers too. Devices in groups you cannot see are not listed.
