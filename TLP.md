mnum   | type   |  uid     | roid    |   pcgid   |  etc
----   | ----   |  ----    | ----    |   ----    | ----
4 byte | 4 byte |  4 bytes | 4 bytes |  4 bytes  | remaining bytes
magic  | pcg    |  user    | room    |  packet   | body
number | type   |  uid     | id      |  id       | 


PACKET TYPES:
1 - PING
2 - JOINED room
3 - AUDIO FRAME
4 - VIDEO FRAME
5 - LEAVE