Byte-sequence test vectors for the Thermaestro gateway protocol and the Nibe bus
framing, copied from [Thermaestro](https://github.com/fnordpojk/thermaestro)'s
`testvectors/`. They are MIT-licensed (see `LICENSE`) so they can live here; the
Python implementation is tested against the same files, so the two stay identical.
Update them by copying the files again, not by editing them here.

`failsafe-runs.txt` is runs of the Python gateway, with what it had after each step: a client
has a block set and is gone, others write, and readings are asked for right around the time a
write can't but show. Each line says when (in microseconds), what, by whom (`own` is the
client with the entry), the register and the value; then whether a reading and a write of
the gateway's own wait for the pump, whether the entry's last write was its client's, how the
block is known to have been activated, and the outcome reported.
