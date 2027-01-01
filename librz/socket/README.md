# RzSocket

the rizin network and communication library,`RzSocket`.It is used to create network connections, send HTTP/web requests, communicate with external processes or serial ports.

RzSocket is the main structure representing a network connection. It stores the connection state including the file descriptor (`fd`), the protocol (`proto`), the port number(`port`), the socket address(`sa`), and whether SSL/TLS is enabled(`is_ssl`).

## What can I expect here?

- Network sockets : functions like `rz_socket_new`,`rz_socket_connect`, `rz_socket_listen`,`rz_socket_read`, `rz_socket_write`, `rz_socket_close`, `rz_socket_free`.
- process communication : functions like `rz_socket_proc_open`, `rz_socket_proc_read`, `rz_socket_write`, `rz_socket_proc_close`.
- HTTP requests : functions like `rz_socket_http_get`, `rz_socket_http_post`.
- rizin pipe

## Architecture

The `socket` library provides a unified interface for network sockets, serial links, HTTP clients/servers, and process/pipe communication.

-`RzSocket`
Main handle storing connection state (`fd`, `proto`, `port`, `sa`, `is_ssl`). 
- specialisation modules
 `socket_http.c`,
 `socket_http_server.c`,
 `socket_serial.c`,
 `socket_proc.c`,
 `rzpipe.c` and `run.c`,separate specialized I/O.

## Usage and Examples


 

