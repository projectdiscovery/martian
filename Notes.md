## Dev Notes

### Broken Pipe / Connection Reset By Peer


**Context:**

when golang server closes a tcp connection it is assumed to be closen
however that isn't true because os considers/assumes the connection is still alive until it receive the final FIN-ACK packet.
and if os waits too long to gracefully close it golang internal scheduler considers this as active connection as reuses it
for subsequent request . which in turn causes `broken pipe`=>write on closed connection and `connection reset by peer`=> read of closed connection
to avoid such cases it is good idea to set linger to x sec (we use 3 sec) . Linger tells os to only wait for 3 sec for ^ FIN-ACK packet
Note: we can't make it zero for proxy use cases since the original behaviour of os connections ^ was introduced so that data is successfully committed
before it is sent . Since Both Client and Server in proxy are on same host 3 sec seems more than enough

```
Ref:
https://itnext.io/forcefully-close-tcp-connections-in-golang-e5f5b1b14ce6
https://gosamples.dev/broken-pipe/
```

>Note: ^ Errors are hidden by default and can be logged when `log.ShowHidden = true`


### Malformed Chunked Encoding

According to RFC other widely known implementations of http proxy. `Transfer-Encoding` is considered as Hop-by-Hop header which means it is totally upto proxy implementation how to implement it. `httputil.ReverseProxy` simply strips `Transfer-Encoding` and sends a normal CL based response. If http proxy decides to implement transfer-encoding there are two choices read and buffer x chunks from server and stream response to client **or** read all resp.Body in buffer/memory and then write/stream. 

we at @projectdiscovery will be sticking with reading all response body at once and keeping `Transfer-Encoding`. since dsl variables need body to evaluate expressions and it is accepted that we load resp body in memory in `proxify` . http std lib internally handles `chunked body` so no need to handle it explicitly, while writing to conn using `res.Write` std lib peeks body content and writes body in appropriate format (i.e chunked). adding/using `httputil.NewChunkedWriter` causes nested/malformed chunks.

Currently martian internally converts transfer-encoding to non-chunked (i.e CL format) as soon as it receives http.Response after all Modifiers are executed at the time of writing to connection it is converted back to Transfer-Encoding. this avoids all errors caused by reading chunked body twice (cause for malformed encoding)

Set `Miscellaneous.StreamChunkedResponses` to forward chunked bodies as they arrive instead. Streaming responses such as server-sent events never end, so buffering them means the client receives nothing. With the option on, response modifiers see the body while it is still being received.

```
Ref:
https://github.com/golang/go/blob/master/src/net/http/httputil/reverseproxy.go
https://stackoverflow.com/questions/29486086/how-http2-http1-1-proxy-handle-the-transfer-encoding
https://github.com/chimurai/http-proxy-middleware/issues/324
```

### HTTP/2 from Clients

Set `Miscellaneous.InterceptHTTP2` to offer `h2` on intercepted TLS connections. Each stream is then served by the HTTP/2 server in `net/http` and goes through the request modifiers, the round tripper and the response modifiers like an HTTP/1 request, so gRPC and other HTTP/2 only clients can be inspected and modified.

- Hosts the MITM config's HTTP/2 relay (`mitm.Config.SetH2Config`) allows keep using the relay.
- A stream's session shares its values with the connection's session. Hijacking a stream gives a connection that collects an HTTP/1 response, which is then sent on the stream.
- Responses are flushed as they arrive and trailers are forwarded. Connection specific headers are removed, as HTTP/2 does not allow them.
- WebSocket over HTTP/2 (RFC 8441) is not supported; clients fall back to HTTP/1.1 for it.
- `Miscellaneous.StripProxyHeaders` applies to streams. `Miscellaneous.SetH1ConnectionHeader` does not, as HTTP/2 has no `Connection` header and streams share the connection.
- gRPC needs HTTP/2 to the upstream as well. An `http.Transport` with a custom dialer or TLS config, which includes the default round tripper, only attempts HTTP/2 with `ForceAttemptHTTP2: true`. Without it, or another HTTP/2 capable round tripper, the upstream refuses the HTTP/1.1 request and gRPC calls get a 502.
