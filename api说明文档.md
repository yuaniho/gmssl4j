# API 说明文档

本文档按包说明当前项目对外建议使用的主要算法 API，重点描述包职责、包内类职责、核心 API 作用以及对应参数含义。

## `org.yuaniho.sm3`

SM3 算法包。

| 类 | 作用 |
| --- | --- |
| `Sm3Digest` | SM3 摘要状态型实现。 |
| `Sm3DigestMeta` | SM3 摘要元信息和注册入口。 |
| `Sm3Hmac` | HMAC-SM3。 |
| `Sm3Kdf` | 基于 SM3 的 X9.63 KDF。 |
| `Sm3Pbkdf2` | PBKDF2-HMAC-SM3。 |

核心 API：

```java
Sm3Digest digest = new Sm3Digest();
digest.update(data);
byte[] hash = digest.doFinal();

Sm3Hmac hmac = new Sm3Hmac(key);
hmac.update(data);
byte[] tag = hmac.doFinal();

byte[] derived = Sm3Kdf.derive(sharedSecret, 32);
byte[] passwordKey = Sm3Pbkdf2.derive(password, salt, 10000, 32);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `new Sm3Digest()` | 创建一个新的 SM3 摘要计算上下文。 | 无。 |
| `Sm3Digest.update(data)` | 向当前摘要上下文追加消息数据，支持一次或多次调用。 | `data` 为待摘要消息字节。 |
| `Sm3Digest.doFinal()` | 完成摘要计算并返回 32 字节 SM3 摘要。 | 无。 |
| `new Sm3Hmac(key)` | 使用指定密钥创建 HMAC-SM3 计算上下文。 | `key` 为 HMAC-SM3 密钥。 |
| `Sm3Hmac.update(data)` | 向当前 HMAC 上下文追加认证数据。 | `data` 为待认证消息字节。 |
| `Sm3Hmac.doFinal()` | 完成 HMAC 计算并返回 32 字节 MAC。 | 无。 |
| `Sm3Kdf.derive(sharedSecret, length)` | 使用 SM3 KDF 从共享秘密派生指定长度密钥材料。 | `sharedSecret` 为输入密钥材料；`length` 为输出长度，单位字节。 |
| `Sm3Pbkdf2.derive(password, salt, iterations, length)` | 使用 PBKDF2-HMAC-SM3 从口令和 salt 派生密钥。 | `password` 为口令字节；`salt` 为盐值；`iterations` 为迭代次数；`length` 为输出长度，单位字节。 |

## `org.yuaniho.sm4`

SM4 算法包。

| 类 | 作用 |
| --- | --- |
| `Sm4BlockCipherMeta` | SM4 分组密码元信息和注册入口。 |
| `Sm4Gcm` | SM4-GCM one-shot AEAD。 |
| `Sm4Ccm` | SM4-CCM one-shot AEAD。 |
| `Sm4Xts` | SM4-XTS 数据单元加密。 |
| `Sm4CbcMac` | SM4-CBC-MAC 状态型实现。 |
| `Sm4CbcSm3Hmac` | SM4-CBC + HMAC-SM3 组合封装。 |
| `Sm4CtrSm3Hmac` | SM4-CTR + HMAC-SM3 组合封装。 |

核心 API：

```java
byte[] ciphertext = BlockCiphers.encrypt(
        Sm4BlockCipherMeta.SM4_META,
        ModeTag.Block.CTR,
        ModeTag.Block.NO_PADDING,
        key,
        iv,
        plaintext);

byte[] encrypted = Sm4Gcm.encrypt(key, iv, aad, plaintext);
byte[] plaintext = Sm4Gcm.decrypt(key, iv, aad, encrypted);

byte[] ccm = Sm4Ccm.encrypt(key, nonce, aad, plaintext);
byte[] recovered = Sm4Ccm.decrypt(key, nonce, aad, ccm);

byte[] xts = Sm4Xts.encrypt(xtsKey, tweak, dataUnit);
byte[] dataUnit = Sm4Xts.decrypt(xtsKey, tweak, xts);

byte[] wrapped = Sm4CtrSm3Hmac.encrypt(key48, iv, aad, plaintext);
byte[] opened = Sm4CtrSm3Hmac.decrypt(key48, iv, aad, wrapped);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `BlockCiphers.encrypt(..., Sm4BlockCipherMeta.SM4_META, ...)` | 通过通用分组密码门面执行 SM4 加密，支持 ECB/CBC/CTR/OFB/CFB/GCM/CCM 等模式。 | `key` 为 16 字节 SM4 密钥；`iv` 为模式 IV；`plaintext` 为明文。 |
| `BlockCiphers.decrypt(..., Sm4BlockCipherMeta.SM4_META, ...)` | 通过通用分组密码门面执行 SM4 解密。 | `key`、`iv` 与加密一致；`ciphertext` 为待解密密文。 |
| `Sm4Gcm.encrypt(key, iv, aad, plaintext)` | 执行 SM4-GCM 认证加密，返回 `ciphertext \|\| tag`。 | `key` 为 16 字节密钥；`iv` 推荐 12 字节；`aad` 为附加认证数据，可为 `null`；`plaintext` 为明文。 |
| `Sm4Gcm.decrypt(key, iv, aad, encrypted)` | 校验 GCM tag 并解密密文。 | `encrypted` 为 `ciphertext \|\| tag`，其余参数需与加密一致。 |
| `Sm4Ccm.encrypt(key, nonce, aad, plaintext)` | 执行 SM4-CCM 认证加密，返回 `ciphertext \|\| tag`。 | `nonce` 为 7 到 13 字节 CCM nonce；其余参数同 AEAD 语义。 |
| `Sm4Ccm.decrypt(key, nonce, aad, encrypted)` | 校验 CCM tag 并解密密文。 | `encrypted` 为 `ciphertext \|\| tag`，其余参数需与加密一致。 |
| `Sm4Xts.encrypt(xtsKey, tweak, dataUnit)` | 使用 SM4-XTS 加密一个存储数据单元。 | `xtsKey` 为 32 字节双 SM4 密钥；`tweak` 为 16 字节数据单元标识；`dataUnit` 为待加密数据单元。 |
| `Sm4Xts.decrypt(xtsKey, tweak, encrypted)` | 使用 SM4-XTS 解密一个存储数据单元。 | `encrypted` 为 XTS 密文数据单元；`xtsKey`、`tweak` 与加密一致。 |
| `Sm4CbcMac.update(data)` | 向 SM4-CBC-MAC 上下文追加待认证数据。 | `data` 为待认证数据。 |
| `Sm4CbcMac.doFinal()` | 完成 CBC-MAC 计算并返回 16 字节 MAC。 | 无。 |
| `Sm4CbcSm3Hmac.encrypt(key48, iv, aad, plaintext)` | 执行 SM4-CBC 加密并附加 HMAC-SM3 认证 tag。 | `key48` 为 48 字节组合密钥，前 16 字节为 SM4 密钥，后 32 字节为 HMAC-SM3 密钥。 |
| `Sm4CbcSm3Hmac.decrypt(key48, iv, aad, encrypted)` | 先校验 HMAC-SM3 tag，再执行 SM4-CBC 解密。 | `encrypted` 为组合封装密文，参数需与加密一致。 |
| `Sm4CtrSm3Hmac.encrypt(key48, iv, aad, plaintext)` | 执行 SM4-CTR 加密并附加 HMAC-SM3 认证 tag。 | `key48`、`iv`、`aad`、`plaintext` 同组合认证加密语义。 |
| `Sm4CtrSm3Hmac.decrypt(key48, iv, aad, encrypted)` | 先校验 HMAC-SM3 tag，再执行 SM4-CTR 解密。 | `encrypted` 为组合封装密文，参数需与加密一致。 |

## `org.yuaniho.zuc`

ZUC 算法包。

| 类 | 作用 |
| --- | --- |
| `Zuc128` | ZUC-128 流密码、密钥流生成、EEA/EIA 工具入口。 |
| `Zuc128Mac` | ZUC-128 MAC。 |
| `Zuc256` | ZUC-256 流密码和密钥流生成。 |
| `Zuc256Mac` | ZUC-256 MAC32/MAC64/MAC128。 |

核心 API：

```java
byte[] ciphertext = Zuc128.encrypt(key, iv, plaintext);
byte[] recovered = Zuc128.decrypt(key, iv, ciphertext);

Zuc128 zuc = new Zuc128(key, iv);
byte[] stream = zuc.generateKeystream(8);

byte[] mac = Zuc128Mac.mac(key, iv, data);

byte[] ciphertext256 = Zuc256.encrypt(key256, iv256, plaintext);
byte[] mac128 = Zuc256Mac.mac(key256, iv256, 128, data);

int[] encrypted = Zuc128.eeaEncrypt(inputWords, nbits, key, count, bearer, direction);
int eiaMac = Zuc128.eiaGenerateMac(data, nbits, key, count, bearer, direction);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `new Zuc128(key, iv)` | 创建 ZUC-128 流密码上下文。 | `key` 为 16 字节 ZUC-128 密钥；`iv` 为 16 字节 IV。 |
| `new Zuc256(key256, iv256)` | 创建 ZUC-256 流密码上下文。 | `key256` 为 32 字节 ZUC-256 密钥；`iv256` 为 23 字节 IV。 |
| `generateKeystream(nwords)` | 生成指定 word 数量的密钥流。 | `nwords` 为要生成的 32-bit word 数量。 |
| `generateStreamKey(output, offset, length)` | 生成指定字节长度的密钥流并写入输出缓冲区。 | `output` 为输出缓冲区；`offset` 为写入偏移；`length` 为写入长度，单位字节。 |
| `Zuc128.encrypt(key, iv, plaintext)` / `Zuc256.encrypt(key256, iv256, plaintext)` | 使用 ZUC 密钥流对输入做异或加密。 | `plaintext` 为明文；密钥和 IV 长度需匹配对应 ZUC 版本。 |
| `Zuc128.decrypt(key, iv, ciphertext)` / `Zuc256.decrypt(key256, iv256, ciphertext)` | 使用同一密钥流对密文做异或恢复明文。 | `ciphertext` 为密文；密钥和 IV 需与加密一致。 |
| `Zuc128Mac.mac(key, iv, data)` | 计算 ZUC-128 MAC。 | `data` 为待认证数据。 |
| `Zuc256Mac.mac(key256, iv256, macbits, data)` | 计算 ZUC-256 MAC。 | `macbits` 为输出位数，支持 32、64、128；`data` 为待认证数据。 |
| `Zuc128.eeaEncrypt(inputWords, nbits, key, count, bearer, direction)` | 执行 3GPP EEA 风格加密。 | `inputWords` 为输入 word 数组；`nbits` 为有效位数；`count`、`bearer`、`direction` 为 3GPP 参数。 |
| `Zuc128.eiaGenerateMac(data, nbits, key, count, bearer, direction)` | 执行 3GPP EIA 风格 MAC 计算。 | `data` 为输入数据；`nbits` 为有效位数；`count`、`bearer`、`direction` 为 3GPP 参数。 |

## `org.yuaniho.sm2.key`

SM2 密钥包。

| 类 | 作用 |
| --- | --- |
| `Sm2PrivateKey` | SM2 私钥对象。 |
| `Sm2PublicKey` | SM2 公钥对象。 |
| `Sm2Keys` | SM2 密钥生成、派生、编码、解码门面。 |
| `Sm2PrivateKeyUtil` | 私钥编码和解析工具。 |
| `Sm2PublicKeyUtil` | 公钥编码和解析工具。 |

核心 API：

```java
Sm2PrivateKey privateKey = Sm2Keys.generatePrivateKey();
Sm2PublicKey publicKey = privateKey.publicKey();

byte[] privateDer = Sm2Keys.encodePrivateKeyDer(privateKey);
Sm2PrivateKey decodedPrivate = Sm2Keys.decodePrivateKeyDer(privateDer);

String publicPem = Sm2Keys.encodePublicKeyPem(publicKey);
Sm2PublicKey decodedPublic = Sm2Keys.decodePublicKeyPem(publicPem);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2Keys.generatePrivateKey()` | 生成新的 SM2 私钥。 | 无参版本使用默认随机源。 |
| `Sm2Keys.generatePrivateKey(random)` | 使用指定随机源生成新的 SM2 私钥。 | `random` 为生成密钥使用的 `SecureRandom`。 |
| `Sm2PrivateKey.publicKey()` | 从私钥计算对应 SM2 公钥。 | 无。 |
| `Sm2PrivateKey.from(rawPrivate)` | 从 32 字节原始私钥构造 SM2 私钥对象。 | `rawPrivate` 为 32 字节私钥值。 |
| `Sm2PublicKey.from(publicKeyBytes)` | 从公钥点编码构造 SM2 公钥对象。 | `publicKeyBytes` 通常为未压缩 SM2 公钥点编码。 |
| `Sm2Keys.encodePrivateKeyDer(privateKey)` / `decodePrivateKeyDer(der)` | SM2 私钥 DER 编码和解析。 | `privateKey` 为 SM2 私钥；`der` 为 DER 编码字节。 |
| `Sm2Keys.encodePublicKeyDer(publicKey)` / `decodePublicKeyDer(der)` | SM2 公钥 DER 编码和解析。 | `publicKey` 为 SM2 公钥；`der` 为 DER 编码字节。 |
| `Sm2Keys.encodePrivateKeyPem(privateKey)` / `decodePrivateKeyPem(privatePem)` | SM2 私钥 PEM 编码和解析。 | `privatePem` 为 PEM 文本。 |
| `Sm2Keys.encodePublicKeyPem(publicKey)` / `decodePublicKeyPem(publicPem)` | SM2 公钥 PEM 编码和解析。 | `publicPem` 为 PEM 文本。 |
| `Sm2Keys.encodeEncryptedPrivateKeyPem(privateKey, password)` / `decodeEncryptedPrivateKeyPem(privatePem, password)` | 加密 SM2 私钥 PEM 编码和解析。 | `password` 为加密或解密私钥 PEM 的口令字节。 |

## `org.yuaniho.sm2.sign`

SM2 签名包。

| 类 | 作用 |
| --- | --- |
| `Sm2Signer` | SM2 签名、验签 one-shot 门面。 |
| `Sm2SignContext` | SM2 分段签名上下文。 |
| `Sm2VerifyContext` | SM2 分段验签上下文。 |
| `Sm2Signature` | SM2 签名结构。 |
| `Sm2SignatureUtil` | SM2 签名 DER 编解码工具。 |

核心 API：

```java
byte[] signature = Sm2Signer.sign(privateKey, userId, message);
boolean ok = Sm2Signer.verify(publicKey, userId, message, signature);

Sm2SignContext sign = Sm2SignContext.init(privateKey, userId);
sign.update(part1);
sign.update(part2);
byte[] der = sign.sign();

Sm2VerifyContext verify = Sm2VerifyContext.init(publicKey, userId);
verify.update(part1);
verify.update(part2);
boolean valid = verify.verify(der);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2Signer.sign(privateKey, userId, message)` | 对消息执行 SM2 签名，返回 DER 编码签名。 | `privateKey` 为签名私钥；`userId` 用于 ZA 计算；`message` 为待签名消息。 |
| `Sm2Signer.signDigest(privateKey, digest)` | 对已计算好的摘要执行 SM2 签名。 | `digest` 为 32 字节摘要；`privateKey` 为签名私钥。 |
| `Sm2Signer.verify(publicKey, userId, message, signature)` | 验证 DER 编码 SM2 签名。 | `publicKey` 为验签公钥；`signature` 为 DER 编码签名；`userId` 和 `message` 需与签名一致。 |
| `Sm2Signer.verifyDigest(publicKey, digest, signature)` | 验证摘要签名。 | `digest` 为 32 字节摘要；`signature` 为 DER 编码签名。 |
| `Sm2SignContext.init(privateKey, userId)` | 创建分段签名上下文。 | `privateKey` 为签名私钥；`userId` 用于 ZA 计算。 |
| `Sm2SignContext.update(data)` | 追加分段消息。 | `data` 为消息片段。 |
| `Sm2SignContext.sign()` | 完成分段签名并返回 DER 签名。 | 无。 |
| `Sm2VerifyContext.init(publicKey, userId)` | 创建分段验签上下文。 | `publicKey` 为验签公钥；`userId` 用于 ZA 计算。 |
| `Sm2VerifyContext.update(data)` | 追加分段消息。 | `data` 为消息片段。 |
| `Sm2VerifyContext.verify(signature)` | 完成分段验签。 | `signature` 为 DER 编码 SM2 签名。 |
| `Sm2SignatureUtil.encodeDer(signature)` / `decodeDer(der)` | SM2 签名结构和 DER 编码互转。 | `signature` 为 SM2 签名结构；`der` 为 DER 编码签名。 |

## `org.yuaniho.sm2.cipher`

SM2 加密包。

| 类 | 作用 |
| --- | --- |
| `Sm2Cipher` | SM2 加密、解密、格式转换门面。 |
| `Sm2Ciphertext` | SM2 密文结构。 |
| `Sm2CiphertextView` | SM2 密文只读视图。 |
| `Sm2CipherTextFormat` | SM2 raw 密文格式枚举。 |

核心 API：

```java
byte[] der = Sm2Cipher.encryptToDer(publicKey, plaintext);
byte[] recovered = Sm2Cipher.decryptFromDer(privateKey, der);

byte[] raw = Sm2Cipher.encryptRaw(publicKey, plaintext, Sm2CipherTextFormat.C1C3C2);
byte[] plaintext = Sm2Cipher.decryptRaw(privateKey, raw, Sm2CipherTextFormat.C1C3C2);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2Cipher.encrypt(publicKey, plaintext)` | 使用 SM2 公钥加密，返回密文结构。 | `publicKey` 为加密公钥；`plaintext` 为明文。 |
| `Sm2Cipher.decrypt(privateKey, ciphertext)` | 使用 SM2 私钥解密密文结构。 | `privateKey` 为解密私钥；`ciphertext` 为 SM2 密文结构。 |
| `Sm2Cipher.encryptToDer(publicKey, plaintext)` | 加密并返回 DER 编码密文。 | `publicKey` 为加密公钥；`plaintext` 为明文。 |
| `Sm2Cipher.decryptFromDer(privateKey, der)` | 解密 DER 编码 SM2 密文。 | `der` 为 DER 编码密文。 |
| `Sm2Cipher.encryptRaw(publicKey, plaintext, format)` | 加密并返回 raw 编码密文。 | `format` 为 raw 格式，取值 `C1C3C2` 或 `C1C2C3`。 |
| `Sm2Cipher.decryptRaw(privateKey, raw, format)` | 解密 raw 编码 SM2 密文。 | `raw` 为 raw 密文；`format` 需与编码格式一致。 |
| `Sm2Cipher.toRaw(ciphertext, format)` / `fromRaw(raw, format)` | SM2 密文结构和 raw 编码互转。 | `ciphertext` 为 SM2 密文结构；`raw` 为 raw 密文字节。 |
| `Sm2Cipher.toDer(ciphertext)` / `fromDer(der)` | SM2 密文结构和 DER 编码互转。 | `der` 为 DER 编码密文。 |

## `org.yuaniho.sm2.exchange`

SM2 密钥交换包。

| 类 | 作用 |
| --- | --- |
| `Sm2KeyEx` | SM2 密钥交换入口。 |
| `Sm2KeyExContext` | SM2 密钥交换上下文。 |
| `Sm2KeyExResult` | SM2 密钥交换结果。 |

核心 API：

```java
// Alice: 发起方
Sm2KeyExContext alice = Sm2KeyEx.createRequestContext(
                alicePrivateKey,
                aliceId,
                bobPublicKey,
                bobId);

// Bob: 响应方
Sm2KeyExContext bob = Sm2KeyEx.createResponseContext(
        bobPrivateKey,
        bobId,
        alicePublicKey,
        aliceId);

// Alice 将 alice.ephemeralPublicKey() 发送给 Bob
// Bob 将 bob.ephemeralPublicKey() 发送给 Alice

Sm2KeyExResult aliceResult = Sm2KeyEx.finishRequest(
        alice,
        bob.ephemeralPublicKey(),
        32);

Sm2KeyExResult bobResult = Sm2KeyEx.finishResponse(
        bob,
        alice.ephemeralPublicKey(),
        32);


// Bob -> Alice：发送 Bob 的确认值
byte[] bobConfirmation = bobResult.confirmation();

// Alice -> Bob：发送 Alice 的确认值
byte[] aliceConfirmation = aliceResult.confirmation();

// 双方校验确认值
boolean aliceOk = aliceResult.verifyPeerConfirmation(bobConfirmation);
boolean bobOk = bobResult.verifyPeerConfirmation(aliceConfirmation);

// 双方得到相同共享密钥
byte[] aliceKey = aliceResult.key();
byte[] bobKey = bobResult.key();
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2KeyEx.createRequestContext(requesterPrivateKey, requesterId, responderPublicKey, responderId)` | 创建发起方密钥交换上下文并生成发起方临时公钥。 | `requesterPrivateKey` 为发起方长期私钥；`requesterId` 为发起方标识；`responderPublicKey` 和 `responderId` 为响应方长期公钥和标识。 |
| `Sm2KeyEx.createResonpseContext(responderPrivateKey, responderId, requesterPublicKey, requesterId)` | 创建响应方密钥交换上下文并生成响应方临时公钥。 | `responderPrivateKey` 为响应方长期私钥；`requesterPublicKey` 和 `requesterId` 为发起方长期公钥和标识。 |
| `Sm2KeyEx.finishRequest(requester, peerEphemeralPublicKey, keyLength)` | 发起方根据响应方临时公钥完成共享密钥计算。 | `requester` 为发起方上下文；`peerEphemeralPublicKey` 为响应方临时公钥；`keyLength` 为输出密钥长度，单位字节。 |
| `Sm2KeyEx.finishResponse(responder, peerEphemeralPublicKey, keyLength)` | 响应方根据发起方临时公钥完成共享密钥计算。 | `responder` 为响应方上下文；`peerEphemeralPublicKey` 为发起方临时公钥；`keyLength` 为输出密钥长度，单位字节。 |
| `Sm2KeyExResult.key()` | 获取协商出的共享密钥。 | 无。 |
| `Sm2KeyExResult.confirmation()` | 获取本方确认值。 | 无。 |
| `Sm2KeyExResult.verifyPeerConfirmation(received)` | 校验对端确认值。 | `received` 为对端发送的确认值。 |

## `org.yuaniho.sm2.expand`

SM2 扩展能力包。

| 类 | 作用 |
| --- | --- |
| `Sm2Ecdh` | SM2 曲线 ECDH 点乘和共享 secret 派生。 |
| `Sm2Recover` | 从 SM2 签名和摘要恢复候选公钥。 |

核心 API：

```java
byte[] secret = Sm2Ecdh.computeSecret(privateKey, peerPublicKey);
Sm2PublicKey[] candidates = Sm2Recover.recoverPublicKeys(signature, digest);
Sm2Signature conjugated = Sm2Recover.conjugate(signature);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2Ecdh.computeSecret(privateKey, peerPublicKey)` | 使用本方 SM2 私钥和对端 SM2 公钥计算 ECDH 共享 secret。 | `privateKey` 为本方 SM2 私钥；`peerPublicKey` 为对端 SM2 公钥。 |
| `Sm2Ecdh.computeSecret(privateKey, peerPublicKeyUncompressed)` | 使用未压缩公钥编码计算 ECDH 共享 secret。 | `peerPublicKeyUncompressed` 为未压缩格式的对端公钥。 |
| `Sm2Recover.recoverPublicKeys(signature, digest)` | 根据签名和摘要恢复可能的 SM2 公钥候选集合。 | `signature` 为 SM2 签名结构；`digest` 为签名对应的 32 字节摘要。 |
| `Sm2Recover.conjugate(signature)` | 生成同一签名的共轭形式。 | `signature` 为 SM2 签名结构。 |

## `org.yuaniho.sm2.expand.commit`

SM2 承诺包。

| 类 | 作用 |
| --- | --- |
| `Sm2Commiter` | 承诺生成和打开验证入口。 |
| `Sm2Commitment` | 承诺值和随机数结构。 |

核心 API：

```java
Sm2Commitment commitment = Sm2Commiter.commit(value);
boolean ok = Sm2Commiter.open(value, commitment);

Sm2Commitment vector = Sm2Commiter.commitVector(v1, v2, v3);
boolean vectorOk = Sm2Commiter.openVector(vector, v1, v2, v3);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2Commiter.commit(value)` | 对单个值生成承诺。 | `value` 为待承诺字节；返回的 `Sm2Commitment` 包含承诺值和打开承诺所需随机数。 |
| `Sm2Commiter.open(value, commitment)` | 使用原始值和承诺对象验证承诺是否匹配。 | `commitment` 为承诺对象；`value` 为待打开验证的原始值。 |
| `Sm2Commiter.commitVector(v1, v2, v3)` | 对多个值生成向量承诺。 | `v1`、`v2`、`v3` 为向量承诺中的多个待承诺值。 |
| `Sm2Commiter.openVector(commitment, v1, v2, v3)` | 验证向量承诺是否匹配原始值集合。 | `commitment` 为向量承诺对象；`v1`、`v2`、`v3` 需与承诺生成时一致。 |

## `org.yuaniho.sm2.expand.blind`

SM2 盲签包。

| 类 | 作用 |
| --- | --- |
| `Sm2BlindSigner` | 签名者侧 commit 和 blind sign 入口。 |
| `Sm2BlindSignContext` | 用户侧盲化、反盲化上下文。 |
| `Sm2BlindCommitment` | 盲签承诺和签名者 nonce。 |
| `Sm2BlindMessage` | 用户发给签名者的盲化消息。 |
| `Sm2BlindSignature` | 签名者返回的盲签响应。 |

核心 API：

```java
Sm2BlindCommitment commitment = Sm2BlindSigner.commit();

Sm2BlindSignContext ctx = Sm2BlindSignContext.init(publicKey, userId);
ctx.update(message);
Sm2BlindMessage blindMessage = ctx.finish(commitment.commitment());

Sm2BlindSignature blindSignature = Sm2BlindSigner.sign(
        privateKey, commitment.nonce(), blindMessage);

Sm2Signature signature = ctx.unblind(blindSignature);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2BlindSigner.commit()` | 签名者生成盲签承诺，并保留本地 nonce。 | 返回的 `Sm2BlindCommitment` 中 `commitment()` 可发送给用户，`nonce()` 只能由签名者保存。 |
| `Sm2BlindSignContext.init(publicKey, userId)` | 用户侧创建盲签上下文。 | `publicKey` 为签名者公钥；`userId` 为 SM2 ZA 计算使用的用户标识。 |
| `Sm2BlindSignContext.update(message)` | 用户侧追加希望获得签名的消息。 | `message` 为原始消息字节。 |
| `Sm2BlindSignContext.finish(commitment)` | 用户根据签名者承诺生成盲化消息。 | `commitment` 为签名者公开发送的承诺字节。 |
| `Sm2BlindSigner.sign(privateKey, nonce, blindMessage)` | 签名者对盲化消息生成盲签响应。 | `privateKey` 为签名者私钥；`nonce` 为签名者 commit 时保存的随机数；`blindMessage` 为用户发送的盲化消息。 |
| `Sm2BlindSignContext.unblind(blindSignature)` | 用户对盲签响应反盲化，得到普通 SM2 签名结构。 | `blindSignature` 为签名者返回的盲签响应。 |

## `org.yuaniho.sm2.expand.share`

SM2 私钥分片包。

| 类 | 作用 |
| --- | --- |
| `Sm2ShareKeyUtil` | 私钥分片和恢复入口。 |
| `Sm2ShareKey` | 单个私钥分片结构。 |

核心 API：

```java
Sm2ShareKey[] shares = Sm2ShareKeyUtil.split(privateKey, recoverCount, totalCount);
Sm2PrivateKey recovered = Sm2ShareKeyUtil.recover(shares);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2ShareKeyUtil.split(privateKey, recoverCount, totalCount)` | 将 SM2 私钥拆分为多个门限分片。 | `privateKey` 为待拆分私钥；`recoverCount` 为恢复私钥所需的最少分片数量；`totalCount` 为生成的总分片数量。 |
| `Sm2ShareKeyUtil.recover(shares)` | 从满足门限数量的分片恢复 SM2 私钥。 | `shares` 为私钥分片数组，至少包含 `recoverCount` 个有效分片。 |
| `Sm2ShareKey` | 表示单个私钥分片。 | `share` 包含分片索引和分片值，用于恢复阶段。 |

## `org.yuaniho.sm2.expand.ring`

SM2 环签名包。

| 类 | 作用 |
| --- | --- |
| `Sm2RingSigner` | 环签名 one-shot 签名入口。 |
| `Sm2RingVerifier` | 环签名 one-shot 验签入口。 |
| `Sm2RingSignContext` | 环签名分段签名上下文。 |
| `Sm2RingVerifyContext` | 环签名分段验签上下文。 |
| `Sm2RingSignature` | 环签名结构。 |
| `Sm2RingSignatureUtil` | 环签名 DER 编解码工具。 |

核心 API：

```java
byte[] der = Sm2RingSigner.sign(privateKey, publicKeys, signerIndex, digest);
boolean ok = Sm2RingVerifier.verify(publicKeys, digest, der);

Sm2RingSignContext sign = Sm2RingSignContext.init(privateKey, publicKeys, signerIndex, userId);
sign.update(message);
Sm2RingSignature signature = sign.sign();

Sm2RingVerifyContext verify = Sm2RingVerifyContext.init(publicKeys, userId);
verify.update(message);
boolean valid = verify.verify(signature);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2RingSigner.sign(privateKey, publicKeys, signerIndex, digest)` | 对摘要生成 SM2 环签名。 | `privateKey` 为实际签名者私钥；`publicKeys` 为环成员公钥集合；`signerIndex` 为签名者公钥索引；`digest` 为 32 字节摘要。 |
| `Sm2RingVerifier.verify(publicKeys, digest, der)` | 验证 DER 编码 SM2 环签名。 | `publicKeys` 为环成员公钥集合；`digest` 为待验签摘要；`der` 为 DER 编码环签名。 |
| `Sm2RingSignContext.init(privateKey, publicKeys, signerIndex, userId)` | 创建分段环签名上下文。 | `userId` 用于消息模式下的 ZA 计算。 |
| `Sm2RingSignContext.update(message)` | 追加分段消息。 | `message` 为消息片段。 |
| `Sm2RingSignContext.sign()` | 完成分段环签名。 | 无。 |
| `Sm2RingVerifyContext.init(publicKeys, userId)` | 创建分段环签名验签上下文。 | `publicKeys` 为环成员公钥集合；`userId` 用于 ZA 计算。 |
| `Sm2RingVerifyContext.update(message)` | 追加分段消息。 | `message` 为消息片段。 |
| `Sm2RingVerifyContext.verify(signature)` | 完成分段环签名验签。 | `signature` 为环签名结构。 |
| `Sm2RingSignatureUtil.encodeDer(signature)` / `decodeDer(der)` | 环签名结构和 DER 编码互转。 | `signature` 为环签名结构；`der` 为 DER 编码环签名。 |

## `org.yuaniho.sm2.expand.elgamal`

SM2 ElGamal 包。

| 类 | 作用 |
| --- | --- |
| `Sm2ElGamal` | SM2 ElGamal 加密、解密、同态运算入口。 |
| `Sm2ElGamalCiphertext` | SM2 ElGamal 密文结构。 |
| `Sm2ElGamalCiphertextUtil` | SM2 ElGamal 密文 DER 编解码工具。 |

核心 API：

```java
Sm2ElGamalCiphertext a = Sm2ElGamal.encrypt(publicKey, 12);
Sm2ElGamalCiphertext b = Sm2ElGamal.encrypt(publicKey, 30);
Sm2ElGamalCiphertext sum = Sm2ElGamal.add(publicKey, a, b);
long value = Sm2ElGamal.decrypt(privateKey, sum, 100);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm2ElGamal.encrypt(publicKey, value)` | 将小整数编码到 SM2 曲线点并执行 ElGamal 加密。 | `publicKey` 为加密公钥；`value` 为待加密小整数。 |
| `Sm2ElGamal.decrypt(privateKey, ciphertext, maxValue)` | 解密 SM2 ElGamal 密文并恢复小整数。 | `privateKey` 为解密私钥；`ciphertext` 为密文；`maxValue` 为暴力恢复小整数的最大搜索值。 |
| `Sm2ElGamal.add(publicKey, a, b)` | 对两个密文执行同态加法。 | `a`、`b` 为同一公钥下的 SM2 ElGamal 密文。 |
| `Sm2ElGamal.multiply(publicKey, ciphertext, scalar)` | 对密文执行同态标量乘。 | `scalar` 为同态乘数。 |
| `Sm2ElGamalCiphertextUtil.encodeDer(ciphertext)` / `decodeDer(der)` | SM2 ElGamal 密文结构和 DER 编码互转。 | `ciphertext` 为密文结构；`der` 为 DER 编码密文。 |

## `org.yuaniho.sm9.sign`

SM9 签名包。

| 类 | 作用 |
| --- | --- |
| `Sm9SignMasterKey` | SM9 签名主密钥。 |
| `Sm9SignPublicKey` | SM9 签名主公钥。 |
| `Sm9SignPrivateKey` | SM9 用户签名私钥。 |
| `Sm9SignKeyUtil` | SM9 签名密钥 DER/PEM 编解码工具。 |
| `Sm9Signer` | SM9 签名和验签入口。 |
| `Sm9SignContext` | SM9 分段签名上下文。 |
| `Sm9VerifyContext` | SM9 分段验签上下文。 |
| `Sm9Signature` | SM9 签名结构。 |
| `Sm9SignatureUtil` | SM9 签名 raw/DER 编解码工具。 |

核心 API：

```java
Sm9SignMasterKey masterKey = Sm9SignMasterKey.generate();
Sm9SignPublicKey publicKey = masterKey.publicKey();
Sm9SignPrivateKey privateKey = masterKey.generatePrivateKey(userId);

Sm9Signature signature = Sm9Signer.sign(privateKey, message);
boolean ok = Sm9Signer.verify(publicKey, userId, message, signature);

Sm9SignContext sign = Sm9SignContext.init(privateKey);
sign.update(part1);
sign.update(part2);
Sm9Signature segmented = sign.sign();
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm9SignMasterKey.generate()` | 生成 SM9 签名主密钥。 | 无参版本使用默认随机源。 |
| `Sm9SignMasterKey.publicKey()` | 从签名主密钥取得签名主公钥。 | 无。 |
| `Sm9SignMasterKey.generatePrivateKey(userId)` | 根据用户标识派生用户签名私钥。 | `userId` 为 SM9 用户身份标识。 |
| `Sm9Signer.sign(privateKey, message)` | 使用用户签名私钥对消息签名。 | `privateKey` 为 SM9 用户签名私钥；`message` 为待签名消息。 |
| `Sm9Signer.verify(publicKey, userId, message, signature)` | 使用签名主公钥和用户标识验证 SM9 签名。 | `publicKey` 为 SM9 签名主公钥；`userId` 为签名者身份；`signature` 为 SM9 签名结构。 |
| `Sm9SignContext.init(privateKey)` | 创建 SM9 分段签名上下文。 | `privateKey` 为用户签名私钥。 |
| `Sm9SignContext.update(data)` | 追加分段消息。 | `data` 为消息片段。 |
| `Sm9SignContext.sign()` | 完成分段签名。 | 无。 |
| `Sm9VerifyContext.init(publicKey, userId)` | 创建 SM9 分段验签上下文。 | `publicKey` 为签名主公钥；`userId` 为签名者身份。 |
| `Sm9VerifyContext.update(data)` | 追加分段消息。 | `data` 为消息片段。 |
| `Sm9VerifyContext.verify(signature)` | 完成分段验签。 | `signature` 为 SM9 签名结构。 |
| `Sm9SignatureUtil.encodeDer(signature)` / `decodeDer(der)` | SM9 签名结构和 DER 编码互转。 | `signature` 为 SM9 签名结构；`der` 为 DER 编码签名。 |
| `Sm9SignKeyUtil.encode*` / `decode*` | SM9 签名密钥 DER、PEM、加密 PEM 等格式编解码。 | `password` 为加密 PEM/DER 口令；`pem` 为 PEM 文本；`der` 为 DER 编码字节。 |

## `org.yuaniho.sm9.cipher`

SM9 加密和 KEM 包。

| 类 | 作用 |
| --- | --- |
| `Sm9EncMasterKey` | SM9 加密主密钥。 |
| `Sm9EncPublicKey` | SM9 加密主公钥。 |
| `Sm9EncPrivateKey` | SM9 用户解密私钥。 |
| `Sm9EncKeyUtil` | SM9 加密密钥 DER/PEM 编解码工具。 |
| `Sm9Cipher` | SM9 加密、解密、KEM 入口。 |
| `Sm9Ciphertext` | SM9 密文结构。 |
| `Sm9CiphertextUtil` | SM9 密文 raw/DER 编解码工具。 |
| `Sm9KemResult` | SM9 KEM 结果。 |

核心 API：

```java
Sm9EncMasterKey masterKey = Sm9EncMasterKey.generate();
Sm9EncPublicKey publicKey = masterKey.publicKey();
Sm9EncPrivateKey privateKey = masterKey.generatePrivateKey(userId);

byte[] der = Sm9Cipher.encryptToDer(publicKey, userId, plaintext);
byte[] recovered = Sm9Cipher.decryptFromDer(privateKey, userId, der);

Sm9KemResult kem = Sm9Cipher.kemEncrypt(publicKey, userId, 32);
byte[] key = Sm9Cipher.kemDecrypt(privateKey, userId, kem.point(), 32);
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm9EncMasterKey.generate()` | 生成 SM9 加密主密钥。 | 无参版本使用默认随机源。 |
| `Sm9EncMasterKey.publicKey()` | 从加密主密钥取得加密主公钥。 | 无。 |
| `Sm9EncMasterKey.generatePrivateKey(userId)` | 根据用户标识派生用户解密私钥。 | `userId` 为 SM9 加密身份标识。 |
| `Sm9Cipher.encrypt(publicKey, userId, plaintext)` | 使用用户标识和加密主公钥执行 SM9 加密，返回密文结构。 | `publicKey` 为 SM9 加密主公钥；`userId` 为接收者身份；`plaintext` 为明文。 |
| `Sm9Cipher.encryptToDer(publicKey, userId, plaintext)` | 执行 SM9 加密并返回 DER 编码密文。 | 参数同 `encrypt`。 |
| `Sm9Cipher.decrypt(privateKey, userId, ciphertext)` | 使用用户解密私钥和用户标识解密密文结构。 | `privateKey` 为用户解密私钥；`userId` 为接收者身份；`ciphertext` 为 SM9 密文结构。 |
| `Sm9Cipher.decryptFromDer(privateKey, userId, der)` | 解密 DER 编码的 SM9 密文。 | `der` 为 DER 编码密文，其余参数同 `decrypt`。 |
| `Sm9Cipher.kemEncrypt(publicKey, userId, keyLength)` | 执行 SM9 KEM 封装，返回派生密钥和封装点。 | `keyLength` 为派生密钥长度，单位字节。 |
| `Sm9Cipher.kemDecrypt(privateKey, userId, point, keyLength)` | 使用用户解密私钥从封装点恢复 KEM 密钥。 | `point` 为封装方生成的 G1 封装点；其余参数需与封装一致。 |
| `Sm9CiphertextUtil.encodeRaw/encodeDer(ciphertext)` | 将 SM9 密文结构编码为 raw 或 DER。 | `ciphertext` 为 SM9 密文结构。 |
| `Sm9CiphertextUtil.decodeRaw/decodeDer(input)` | 从 raw 或 DER 解析 SM9 密文结构。 | `input` 为 raw 或 DER 编码密文字节。 |
| `Sm9EncKeyUtil.encode*` / `decode*` | SM9 加密密钥 DER、PEM、加密 PEM 等格式编解码。 | `password` 为加密 PEM/DER 口令；`pem` 为 PEM 文本；`der` 为 DER 编码字节。 |

## `org.yuaniho.sm9.exchange`

SM9 密钥交换包。

| 类 | 作用 |
| --- | --- |
| `Sm9ExMasterKey` | SM9 密钥交换主密钥。 |
| `Sm9ExPublicKey` | SM9 密钥交换主公钥。 |
| `Sm9ExPrivateKey` | SM9 用户交换私钥。 |
| `Sm9ExKeyUtil` | SM9 交换密钥 DER/PEM 编解码工具。 |
| `Sm9KeyEx` | SM9 密钥交换入口。 |
| `Sm9KeyExContext` | SM9 密钥交换上下文。 |
| `Sm9KeyExResult` | SM9 密钥交换结果。 |

核心 API：

```java
Sm9ExMasterKey masterKey = Sm9ExMasterKey.generate();
Sm9ExPublicKey publicKey = masterKey.publicKey();
Sm9ExPrivateKey aliceKey = masterKey.generatePrivateKey(aliceId);
Sm9ExPrivateKey bobKey = masterKey.generatePrivateKey(bobId);

Sm9KeyExContext alice = Sm9KeyEx.createRequestContext(aliceKey, aliceId, bobId);
Sm9KeyExContext bob = Sm9KeyEx.createResponseContext(bobKey, bobId, aliceId);

Sm9KeyExResult aliceResult = Sm9KeyEx.finishRequest(alice, bob.ephemeralPublicKey(), 16);
Sm9KeyExResult bobResult = Sm9KeyEx.finishResponse(bob, alice.ephemeralPublicKey(), 16);

boolean aliceOk = aliceResult.verifyPeerConfirmation(bobResult.confirmation());
boolean bobOk = bobResult.verifyPeerConfirmation(aliceResult.confirmation());
byte[] sharedKey = aliceResult.key();
```

API 作用与参数：

| API | 作用 | 参数 |
| --- | --- | --- |
| `Sm9ExMasterKey.generate()` | 生成 SM9 密钥交换主密钥。 | 无参版本使用默认随机源。 |
| `Sm9ExMasterKey.publicKey()` | 从交换主密钥取得交换主公钥。 | 无。 |
| `Sm9ExMasterKey.generatePrivateKey(userId)` | 根据用户标识派生用户交换私钥。 | `userId` 为 SM9 用户身份标识。 |
| `Sm9KeyEx.createRequestContext(privateKey, selfId, peerId)` | 创建发起方密钥交换上下文，并生成发起方临时公钥。 | `privateKey` 为本方用户交换私钥；`selfId` 为本方身份；`peerId` 为对端身份。 |
| `Sm9KeyEx.createResponseContext(privateKey, selfId, peerId)` | 创建响应方密钥交换上下文，并生成响应方临时公钥。 | 参数同 `createRequestContext`，角色为响应方。 |
| `Sm9KeyEx.finishRequest(context, peerEphemeralPublicKey, keyLength)` | 发起方根据响应方临时公钥完成共享密钥计算。 | `context` 为发起方上下文；`peerEphemeralPublicKey` 为响应方临时公钥；`keyLength` 为共享密钥长度，单位字节。 |
| `Sm9KeyEx.finishResponse(context, peerEphemeralPublicKey, keyLength)` | 响应方根据发起方临时公钥完成共享密钥计算。 | `context` 为响应方上下文；`peerEphemeralPublicKey` 为发起方临时公钥；`keyLength` 为共享密钥长度，单位字节。 |
| `Sm9KeyExResult.key()` | 获取协商出的共享密钥。 | 无。 |
| `Sm9KeyExResult.confirmation()` | 获取本方确认值。 | 无。 |
| `Sm9KeyExResult.verifyPeerConfirmation(confirmation)` | 校验对端确认值。 | `confirmation` 为对端发送的确认值。 |
| `Sm9ExKeyUtil.encode*` / `decode*` | SM9 交换密钥 DER、PEM、加密 PEM 等格式编解码。 | `password` 为加密 PEM/DER 口令；`pem` 为 PEM 文本；`der` 为 DER 编码字节。 |
