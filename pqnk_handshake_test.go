package nyquist

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem/schemes"

	"github.com/katzenpost/nyquist/cipher"
	"github.com/katzenpost/nyquist/hash"
	"github.com/katzenpost/nyquist/kem"
	"github.com/katzenpost/nyquist/pattern"
	"github.com/katzenpost/nyquist/seec"
)

// TestPqNKHandshake 驗證 pqNK 兩則訊息的握手能正常完成。
//
// pqNK:
//
//	<- s          (pre-message: client 事先已知 server 靜態公鑰)
//	...
//	-> skem, e    (msg1)
//	<- ekem       (msg2)
func TestPqNKHandshake(t *testing.T) {
	require := require.New(t)

	// 兩種建構方式等價，先用字串比較不容易寫錯
	protocol, err := NewProtocol("Noise_pqNK_Kyber768-X25519_ChaChaPoly_BLAKE2s")
	require.NoError(err, "NewProtocol")

	require.Equal(protocol, &Protocol{
		Pattern: pattern.PqNK,
		KEM:     schemes.ByName("Kyber768-X25519"),
		Cipher:  cipher.ChaChaPoly,
		Hash:    hash.BLAKE2s,
	}, "protocol name 與手動建構應一致")

	seecGenRand, err := seec.GenKeyPRPAES(rand.Reader, 256)
	require.NoError(err, "seec.GenKeyPRPAES")

	// NK：只有 responder(server) 有靜態金鑰
	_, serverStatic := kem.GenerateKeypair(protocol.KEM, seecGenRand)

	// client 事先持有 server 的靜態公鑰。
	// 在你的設計裡，這把 pk 來自快取 / fetch，且已對照鏈上 hash 驗證過。
	clientCfg := &HandshakeConfig{
		Protocol: protocol,
		KEM: &KEMConfig{
			RemoteStatic: serverStatic.Public(),
			GenKey:       seec.GenKeyPRPAES, // 可省略，省略則用原始亂數
		},
		IsInitiator: true,
	}

	serverCfg := &HandshakeConfig{
		Protocol: protocol,
		KEM: &KEMConfig{
			LocalStatic: serverStatic,
			GenKey:      seec.GenKeyPRPAES,
		},
		IsInitiator: false,
	}

	clientHs, err := NewHandshake(clientCfg)
	require.NoError(err, "NewHandshake(client)")
	defer clientHs.Reset()

	serverHs, err := NewHandshake(serverCfg)
	require.NoError(err, "NewHandshake(server)")
	defer serverHs.Reset()

	// ---- msg1: client -> server, `skem, e` ----
	msg1, err := clientHs.WriteMessage(nil, nil)
	require.NoError(err, "client.WriteMessage(msg1)")
	t.Logf("msg1 = %d bytes", len(msg1))

	_, err = serverHs.ReadMessage(nil, msg1)
	require.NoError(err, "server.ReadMessage(msg1)")

	// ---- msg2: server -> client, `ekem` ----
	// 這是 pattern 的最後一則，所以兩邊都回 ErrDone
	msg2, err := serverHs.WriteMessage(nil, nil)
	require.Equal(ErrDone, err, "server.WriteMessage(msg2) 應回 ErrDone")
	t.Logf("msg2 = %d bytes", len(msg2))

	_, err = clientHs.ReadMessage(nil, msg2)
	require.Equal(ErrDone, err, "client.ReadMessage(msg2) 應回 ErrDone")

	clientStatus := clientHs.GetStatus()
	serverStatus := serverHs.GetStatus()

	// ---- 驗收條件 ----

	// 1. 雙方導出相同的 handshake hash（代表 transcript 一致）
	require.Equal(clientStatus.HandshakeHash, serverStatus.HandshakeHash,
		"handshake hash 應一致")

	// 2. client 認證到的就是它事先持有的那把 server 靜態公鑰
	require.True(clientStatus.KEM.RemoteStatic.Equal(serverStatic.Public()),
		"client 認證到的 server 靜態公鑰應相符")

	// 3. NK 特性：client 沒有靜態金鑰，server 學不到 client 身分
	require.Nil(serverStatus.KEM.RemoteStatic,
		"NK: server 不應取得 client 的靜態公鑰")

	// 4. PQNoise 特性：responder 不送自己的 ephemeral
	//    （這與古典 Noise 不同，見論文 2.3 節）
	require.Nil(clientStatus.KEM.RemoteEphemeral,
		"pqNK: server 不送 e，所以 client 沒有 remote ephemeral")
	require.Nil(serverStatus.KEM.LocalEphemeral,
		"pqNK: server 不產生 e")

	// ---- transport 階段 ----
	clientTx, clientRx := clientStatus.CipherStates[0], clientStatus.CipherStates[1]
	serverRx, serverTx := serverStatus.CipherStates[0], serverStatus.CipherStates[1] // 順序相反
	defer func() {
		clientTx.Reset()
		clientRx.Reset()
		serverTx.Reset()
		serverRx.Reset()
	}()

	// client -> server
	ptC := []byte("hello from client")
	ctC, err := clientTx.EncryptWithAd(nil, nil, ptC)
	require.NoError(err, "clientTx.EncryptWithAd")
	gotC, err := serverRx.DecryptWithAd(nil, nil, ctC)
	require.NoError(err, "serverRx.DecryptWithAd")
	require.Equal(ptC, gotC)

	// server -> client
	ptS := []byte("hello from server")
	ctS, err := serverTx.EncryptWithAd(nil, nil, ptS)
	require.NoError(err, "serverTx.EncryptWithAd")
	gotS, err := clientRx.DecryptWithAd(nil, nil, ctS)
	require.NoError(err, "clientRx.DecryptWithAd")
	require.Equal(ptS, gotS)
}

// TestPqNKWrongStaticKey 負向測試：client 拿到錯的 server 靜態公鑰，
// 握手應該失敗而不是靜默成功。
//
// 這對應你的威脅模型：hash 比對通過但 pk 其實是攻擊者的，
// 或 client 用了過期的快取 pk。
func TestPqNKWrongStaticKey(t *testing.T) {
	require := require.New(t)

	protocol, err := NewProtocol("Noise_pqNK_Kyber768-X25519_ChaChaPoly_BLAKE2s")
	require.NoError(err)

	seecGenRand, err := seec.GenKeyPRPAES(rand.Reader, 256)
	require.NoError(err)

	_, serverStatic := kem.GenerateKeypair(protocol.KEM, seecGenRand)
	_, wrongStatic := kem.GenerateKeypair(protocol.KEM, seecGenRand) // 攻擊者 / 過期的 key

	clientHs, err := NewHandshake(&HandshakeConfig{
		Protocol: protocol,
		KEM: &KEMConfig{
			RemoteStatic: wrongStatic.Public(), // 錯的
			GenKey:       seec.GenKeyPRPAES,
		},
		IsInitiator: true,
	})
	require.NoError(err)
	defer clientHs.Reset()

	serverHs, err := NewHandshake(&HandshakeConfig{
		Protocol: protocol,
		KEM: &KEMConfig{
			LocalStatic: serverStatic, // 真的
			GenKey:      seec.GenKeyPRPAES,
		},
		IsInitiator: false,
	})
	require.NoError(err)
	defer serverHs.Reset()

	msg1, err := clientHs.WriteMessage(nil, nil)
	require.NoError(err, "client 仍然寫得出 msg1（它不知道 pk 是錯的）")

	// server 用自己的私鑰 decapsulate 一個不是對它封裝的密文，
	// 導出的金鑰與 client 不同 → 後續 AEAD 應該解不開。
	_, err = serverHs.ReadMessage(nil, msg1)
	if err == nil {
		// 若 ReadMessage 沒立刻失敗（KEM 隱式拒絕），
		// 那麼失敗會在下一步或 transport 階段浮現。
		msg2, err2 := serverHs.WriteMessage(nil, nil)
		require.Equal(ErrDone, err2)

		_, err3 := clientHs.ReadMessage(nil, msg2)
		require.Error(err3, "client 應無法解開 server 的 msg2")
		return
	}
	require.Error(err, "server 應拒絕 msg1")
}
