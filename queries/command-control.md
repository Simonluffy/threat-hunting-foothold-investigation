

## DNS Tunneling

```kql
network.protocol: dns
AND NOT dns.question.name: *arpa*```

## DNS Process*Attribution

```kql
host.name: WK*TN-1*
AND destination.ip: 167.71.198.43
AND destination.port: 53
```