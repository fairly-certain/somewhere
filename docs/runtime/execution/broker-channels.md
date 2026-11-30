# Broker channels

A broker channel lets a guest reach `sw-broker` on the host with no credential on its
disk (track D's D2 on Firecracker, F181). The runtime lists the capability
`broker-channels` from registry schema 72.

## How a connection travels

1. `swd` makes a channel directory for each machine made from a capture, as D2 does for
   Docker, and opens `broker.sock` in it while the machine runs.
2. The Firecracker kind binds the machine to the directory with
   `PUT /v1/machines/{id}/broker-channel` and `directory`. Only the machine's owner may, and
   only to a directory it owns that no other user can write. An empty directory clears it.
3. While the machine runs, the runtime listens on `v.sock_7700` in the VM's jail, the path
   Firecracker connects a guest's connection to host port 7700 to.
4. In the guest, `sw-guestd --forward-broker vsock:7700` listens on `127.0.0.1:7700` and
   connects each request to host port 7700.
5. The runtime connects to `broker.sock` through a descriptor of the channel directory,
   opened without following a link, and splices the bytes. It refuses a socket whose
   listener does not run as the channel's owner.

The relay copies bytes and parses none. The broker identifies the machine by the socket that
accepted the connection, as on Docker.

## Rules

- The relay socket is made in the runtime's private `relay` directory, given to the VM's
  account there, then renamed into the jail. Nothing that follows a link is done to a path in
  the jail, which the VM's account owns.
- A start or a stop opens or closes the relay at once. The supervisor checks every five
  seconds, so a runtime restart opens the relays of the running machines again. Between the
  restart and that check a guest's request fails and nothing else changes.
- Machine destruction removes `v.sock_7700` with the jail's other sockets.

## Not proven

The relay and its checks have source tests over Unix sockets. Firecracker's own mapping of a
guest connection to `v.sock_7700` is first run by the Firecracker broker gate after the
runtime is installed. The base image does not yet start the forwarder; the gate starts it.
