# README.md  

> [!NOTE]
>
> This project is intended for educational purposes only, to understand the inner workings of the TLS 1.3 protocol. It is not designed for production use or security testing.

I made this codebase in order to understand how exactly the protocol is implemented and where is 'security' buried.  
In short - a trusted 3rd party makes the music.

## Concept

### 2 problems

Basically, for non-cbs the idea of having a **pre-existing** secured channel seems viable. Some math here and there, and if you haven't witnessed and sniffed the negotiation part there is nothing you can do: gpg, hashes, XORs, rainbow tables, salt - it's all well known, there is no magic.
So moving to the web, knowing you can have something 'secured', new problems arise: how to make this first contact on obviously unsecure channel?  

### Negotiation for sake of security  

Imagine you agreed with your counterpart on a large, common number, say 300. You have a=5 and a\`=a*300=1500, and your counterpart has b=7 and b\`=b*300=2100. You give a\` and receive b\`. Each side has no original(a and b) of it's counterpart. Now each side simply gets same end result from respective multiplication, as a\*b\`*300 \=\= b\*a\`*300 \=\= 10500.  
Generally it's called Diffie–Hellman key exchange and according [Wikipage](https://en.wikipedia.org/wiki/Diffie%E2%80%93Hellman_key_exchange) covers the concept pretty well.  
Now we know, that it is possible to exchange 2 public keys between two sides without being exposed.

### Authentication via Certificates (PKI)

The Diffie–Hellman exchange described above ensures the secrecy of the session key from a passive observer. However, it doesn't guarantee that you're communicating with the server you expect. Anyone can send their public key and impersonate the intended server.

To solve this problem, TLS uses digital certificates. The server provides a certificate containing its public key and identifying information (e.g., domain name). This certificate is signed with the private key of a trusted certificate authority (CA). The client, in turn, stores the public keys of trusted CAs (usually built into the operating system or browser).

When the client receives a certificate from the server, it verifies the CA's signature. If the signature is correct, the client can be confident that the contents of the certificate (including the server's public key) have not been modified since the CA signed it. Furthermore, the CA verifies that this public key actually belongs to the server with the specified name. This prevents an attacker from substituting their own certificate because they don't have the private key of a trusted CA to create a valid signature. If they simply try to transmit the legitimate server's authentic certificate, they won't be able to decrypt the traffic because they don't have the corresponding private key.

So, thanks to the certificate + CA signature combination, the client gains the necessary "prior knowledge"—trust in the CA—to establish a genuine secure connection even without a direct agreement with the server.

### Final reasoning

In essence, establishing a secure connection with guaranteed authenticity requires some form of prior trust. TLS achieves this by leveraging a Public Key Infrastructure (PKI) where Certificate Authorities (CAs) act as trusted third parties. The client implicitly trusts the CA to vouch for the server's identity, thus providing the necessary prior knowledge to bootstrap a secure, authenticated channel.

## Code

### Setting up

Python ritual:

1. Check python presence: `which python3`(UNIX) or `where python3`(NT)
2. Summon virtual environment: `python3 -m venv .venv && .venv/bin/activate`
3. Pull deps: `pip install -r requirements.txt`

### Running

Repo consists out of 3 separate scripts: server.py, client.py and proxy.py. Proxy is optional.
Open 2(or 3) terminal windows, activate venv and run:

1. `python src/server/server.py` to lock socket and accept connections.
Script will choose the free one in the range 60000-60010. It will be outputed on start. Default is 60002.

2. `python src/proxy.py <optional SERVER-IP(default is 60002)>` to connect to server.

3. Run `python src/client/client.py <optional PROXY-IP(default is 60001)>` in second terminal to initiate connection.

You can also use socat, e.g. `socat -v TCP-LISTEN:<LISTENING-PORT>,fork,reuseaddr TCP:localhost:<RETRANSMITTING-ON-SERVER-PORT>`, but it gives cumbersome output, that is hard to move further(for example to Wireshark) because of ...

### Example

This is the example of usage with **server<-->proxy<-->client** chain:

[Footage](https://private-user-images.githubusercontent.com/126925878/556570456-b9f7c166-53c6-4ea5-a8fd-45bc1e6a5872.mp4?jwt=eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJnaXRodWIuY29tIiwiYXVkIjoicmF3LmdpdGh1YnVzZXJjb250ZW50LmNvbSIsImtleSI6ImtleTUiLCJleHAiOjE3NzIzNjU4NjAsIm5iZiI6MTc3MjM2NTU2MCwicGF0aCI6Ii8xMjY5MjU4NzgvNTU2NTcwNDU2LWI5ZjdjMTY2LTUzYzYtNGVhNS1hOGZkLTQ1YmMxZTZhNTg3Mi5tcDQ_WC1BbXotQWxnb3JpdGhtPUFXUzQtSE1BQy1TSEEyNTYmWC1BbXotQ3JlZGVudGlhbD1BS0lBVkNPRFlMU0E1M1BRSzRaQSUyRjIwMjYwMzAxJTJGdXMtZWFzdC0xJTJGczMlMkZhd3M0X3JlcXVlc3QmWC1BbXotRGF0ZT0yMDI2MDMwMVQxMTQ2MDBaJlgtQW16LUV4cGlyZXM9MzAwJlgtQW16LVNpZ25hdHVyZT1jZjZkZjU2MTk0NjJjYzBkZjVmOTc0YjNjYTI5ZDM2YjViYWExOGE3NWZjNTRlNDlmNzRjZWMzYTIwNmQwMTQ0JlgtQW16LVNpZ25lZEhlYWRlcnM9aG9zdCJ9.3r0TdNmmQt-IR_CrSsf5WsD9REOWTdfu9-2roiJTKy0)

## LICENCE

  Project is distributed under [MIT Licence](LICENCE)
