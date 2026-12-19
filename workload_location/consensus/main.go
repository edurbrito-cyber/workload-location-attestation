// Four-process laboratory adapter. Consensus and durable signing use CometBFT.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/node"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/proxy"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"
	"github.com/cometbft/cometbft/types"
	gogotypes "github.com/cosmos/gogoproto/types"
)

type State struct {
	Height    int64           `json:"height"`
	Sequence  int64           `json:"sequence"`
	Anchor    string          `json:"anchor"`
	SID       string          `json:"sid"`
	Closed    bool            `json:"closed"`
	Hash      []byte          `json:"hash"`
	LastValue json.RawMessage `json:"last_value,omitempty"`
}
type Value struct {
	Sequence int64  `json:"sequence"`
	Parent   string `json:"parent"`
	SID      string `json:"sid"`
	Kind     string `json:"kind"`
	Finding  string `json:"finding"`
	Anchor   string `json:"anchor"`
}
type Envelope struct {
	Value Value `json:"value"`
}
type App struct {
	abci.BaseApplication
	state                          State
	home, python, checker, profile string
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func read(path string, v any) { b, e := os.ReadFile(path); must(e); must(json.Unmarshal(b, v)) }
func write(path string, v any) {
	b, e := json.MarshalIndent(v, "", "  ")
	must(e)
	must(os.WriteFile(path, append(b, '\n'), 0600))
}
func (a *App) event(kind string, fields map[string]any) {
	fields["event"] = kind
	fields["host_unix_ns"] = time.Now().UnixNano()
	b, _ := json.Marshal(fields)
	f, e := os.OpenFile(filepath.Join(a.home, "app-events.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if e == nil {
		f.Write(append(b, '\n'))
		f.Close()
	}
}
func (a *App) validate(tx []byte) error {
	var e Envelope
	if err := json.Unmarshal(tx, &e); err != nil {
		return err
	}
	v := e.Value
	if v.Sequence != a.state.Sequence+1 || v.Parent != a.state.Anchor || a.state.Closed {
		return fmt.Errorf("application sequence, parent or terminal state")
	}
	if a.state.Sequence == 0 {
		if v.Kind != "OPEN" || v.Parent != "" {
			return fmt.Errorf("OPEN required")
		}
	} else if v.SID != a.state.SID || v.Kind == "OPEN" {
		return fmt.Errorf("session changed")
	}
	state, _ := json.Marshal(a.state)
	command := exec.Command(a.python, a.checker, "--profile", a.profile, "--state", string(state))
	command.Stdin = bytes.NewReader(tx)
	out, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("deterministic checker: %s", out)
	}
	return nil
}
func (a *App) Info(context.Context, *abci.RequestInfo) (*abci.ResponseInfo, error) {
	return &abci.ResponseInfo{Data: "ERA session laboratory", Version: "0.1.0-comet-0.38.26", LastBlockHeight: a.state.Height, LastBlockAppHash: a.state.Hash}, nil
}
func (a *App) CheckTx(_ context.Context, r *abci.RequestCheckTx) (*abci.ResponseCheckTx, error) {
	e := a.validate(r.Tx)
	if e != nil {
		a.event("check_reject", map[string]any{"reason": e.Error()})
		return &abci.ResponseCheckTx{Code: 1, Log: e.Error()}, nil
	}
	return &abci.ResponseCheckTx{Code: 0}, nil
}
func (a *App) PrepareProposal(_ context.Context, r *abci.RequestPrepareProposal) (*abci.ResponsePrepareProposal, error) {
	for _, tx := range r.Txs {
		if a.validate(tx) == nil {
			return &abci.ResponsePrepareProposal{Txs: [][]byte{tx}}, nil
		}
	}
	return &abci.ResponsePrepareProposal{}, nil
}
func (a *App) ProcessProposal(_ context.Context, r *abci.RequestProcessProposal) (*abci.ResponseProcessProposal, error) {
	start := time.Now()
	valid := len(r.Txs) <= 1
	reason := ""
	for _, tx := range r.Txs {
		if e := a.validate(tx); e != nil {
			valid = false
			reason = e.Error()
		}
	}
	a.event("process_proposal", map[string]any{"height": r.Height, "valid": valid, "tx_count": len(r.Txs), "elapsed_ns": time.Since(start).Nanoseconds(), "reason": reason})
	status := abci.ResponseProcessProposal_ACCEPT
	if !valid {
		status = abci.ResponseProcessProposal_REJECT
	}
	return &abci.ResponseProcessProposal{Status: status}, nil
}
func (a *App) FinalizeBlock(_ context.Context, r *abci.RequestFinalizeBlock) (*abci.ResponseFinalizeBlock, error) {
	results := make([]*abci.ExecTxResult, len(r.Txs))
	for i, tx := range r.Txs {
		if e := a.validate(tx); e != nil {
			return nil, e
		}
		var e Envelope
		must(json.Unmarshal(tx, &e))
		a.state.Sequence = e.Value.Sequence
		a.state.Anchor = e.Value.Anchor
		a.state.SID = e.Value.SID
		var raw struct {
			Value json.RawMessage `json:"value"`
		}
		must(json.Unmarshal(tx, &raw))
		a.state.LastValue = raw.Value
		a.state.Closed = e.Value.Kind == "CLOSE" || e.Value.Finding != "supported"
		results[i] = &abci.ExecTxResult{Code: 0}
	}
	a.state.Height = r.Height
	if len(r.Txs) > 0 {
		s := sha256.Sum256([]byte(a.state.Anchor))
		a.state.Hash = s[:]
	}
	a.event("finalize_block", map[string]any{"height": r.Height, "sequence": a.state.Sequence, "anchor": a.state.Anchor})
	return &abci.ResponseFinalizeBlock{TxResults: results, AppHash: a.state.Hash}, nil
}
func (a *App) Commit(context.Context, *abci.RequestCommit) (*abci.ResponseCommit, error) {
	target := filepath.Join(a.home, "application-state.json")
	write(target+".tmp", a.state)
	must(os.Rename(target+".tmp", target))
	return &abci.ResponseCommit{}, nil
}

func config(home string, index, base int) *cfg.Config {
	c := cfg.DefaultConfig()
	c.SetRoot(home)
	c.Moniker = fmt.Sprintf("appraiser-%d", index)
	c.RPC.ListenAddress = fmt.Sprintf("tcp://127.0.0.1:%d", base+index*10)
	c.P2P.ListenAddress = fmt.Sprintf("tcp://127.0.0.1:%d", base+index*10+1)
	c.P2P.AddrBookStrict = false
	c.P2P.AllowDuplicateIP = true
	c.P2P.PexReactor = false
	c.Consensus.CreateEmptyBlocks = false
	c.Consensus.TimeoutCommit = 100 * time.Millisecond
	c.Consensus.TimeoutPropose = 700 * time.Millisecond
	c.Consensus.TimeoutProposeDelta = 300 * time.Millisecond
	c.Consensus.TimeoutPrevote = 300 * time.Millisecond
	c.Consensus.TimeoutPrecommit = 300 * time.Millisecond
	c.Instrumentation.Prometheus = true
	c.Instrumentation.PrometheusListenAddr = fmt.Sprintf("127.0.0.1:%d", base+index*10+2)
	c.RPC.MaxBodyBytes = 16 * 1024 * 1024
	c.RPC.TimeoutBroadcastTxCommit = 120 * time.Second
	c.Mempool.MaxTxBytes = 8 * 1024 * 1024
	return c
}
func initialise(root, chain string, base int) {
	must(os.MkdirAll(root, 0700))
	g := types.GenesisDoc{GenesisTime: time.Now().UTC(), ChainID: chain, ConsensusParams: types.DefaultConsensusParams()}
	g.ConsensusParams.Block.MaxBytes = 16 * 1024 * 1024
	nodes := []string{}
	vals := []*types.Validator{}
	clockKeys := map[string]string{}
	for i := 0; i < 4; i++ {
		home := filepath.Join(root, fmt.Sprintf("node%d", i))
		must(os.MkdirAll(filepath.Join(home, "config"), 0700))
		must(os.MkdirAll(filepath.Join(home, "data"), 0700))
		c := config(home, i, base)
		pv := privval.LoadOrGenFilePV(c.PrivValidatorKeyFile(), c.PrivValidatorStateFile())
		pub, e := pv.GetPubKey()
		must(e)
		g.Validators = append(g.Validators, types.GenesisValidator{Address: pub.Address(), PubKey: pub, Power: 1, Name: fmt.Sprintf("V%d", i+1)})
		vals = append(vals, types.NewValidator(pub, 1))
		clockKey := ed25519.GenPrivKey()
		write(filepath.Join(home, "config", "clock-key.json"), map[string]string{"private_key_base64": base64.StdEncoding.EncodeToString(clockKey)})
		clockKeys[hex.EncodeToString(pub.Address())] = hex.EncodeToString(clockKey.PubKey().Bytes())
		key, e := p2p.LoadOrGenNodeKey(c.NodeKeyFile())
		must(e)
		nodes = append(nodes, fmt.Sprintf("%s@127.0.0.1:%d", key.ID(), base+i*10+1))
	}
	for i := 0; i < 4; i++ {
		c := config(filepath.Join(root, fmt.Sprintf("node%d", i)), i, base)
		peers := ""
		for j, p := range nodes {
			if j != i {
				if peers != "" {
					peers += ","
				}
				peers += p
			}
		}
		c.P2P.PersistentPeers = peers
		cfg.WriteConfigFile(filepath.Join(c.RootDir, "config", "config.toml"), c)
		must(g.SaveAs(c.GenesisFile()))
	}
	manifest := map[string]any{"schema": "era.comet-committee.v1", "chain_id": chain, "backend": "CometBFT v0.38.26", "validator_hash_hex": hex.EncodeToString(types.NewValidatorSet(vals).Hash()), "quorum": 3, "fault_budget": 1, "base_port": base, "administrative_independence": false}
	members := []map[string]any{}
	for _, v := range vals {
		members = append(members, map[string]any{"address_hex": hex.EncodeToString(v.Address), "public_key_hex": hex.EncodeToString(v.PubKey.Bytes()), "power": 1, "clock_public_key_hex": clockKeys[hex.EncodeToString(v.Address)]})
	}
	manifest["members"] = members
	manifest["clock_uncertainty_ns"] = 1000000
	write(filepath.Join(root, "committee.json"), manifest)
}
func runNode(home, python, checker, profile string) {
	c := cfg.DefaultConfig().SetRoot(home) // Read the generated config through Viper-free JSON companion.
	var m map[string]any
	read(filepath.Join(filepath.Dir(home), "committee.json"), &m)
	idx, e := strconv.Atoi(filepath.Base(home)[4:])
	must(e)
	c = config(home, idx, int(m["base_port"].(float64)))
	peers := ""
	for j := 0; j < 4; j++ {
		if j == idx {
			continue
		}
		other := config(filepath.Join(filepath.Dir(home), fmt.Sprintf("node%d", j)), j, int(m["base_port"].(float64)))
		k, e := p2p.LoadNodeKey(other.NodeKeyFile())
		must(e)
		if peers != "" {
			peers += ","
		}
		peers += fmt.Sprintf("%s@127.0.0.1:%d", k.ID(), int(m["base_port"].(float64))+j*10+1)
	}
	c.P2P.PersistentPeers = peers
	a := &App{home: home, python: python, checker: checker, profile: profile}
	if _, e := os.Stat(filepath.Join(home, "application-state.json")); e == nil {
		read(filepath.Join(home, "application-state.json"), &a.state)
	}
	pv := privval.LoadFilePV(c.PrivValidatorKeyFile(), c.PrivValidatorStateFile())
	key, e := p2p.LoadNodeKey(c.NodeKeyFile())
	must(e)
	n, e := node.NewNode(c, pv, key, proxy.NewLocalClientCreator(a), node.DefaultGenesisDocProviderFunc(c), cfg.DefaultDBProvider, node.DefaultMetricsProvider(c.Instrumentation), log.NewTMLogger(log.NewSyncWriter(os.Stdout)))
	must(e)
	must(n.Start())
	var ck map[string]string
	read(filepath.Join(home, "config", "clock-key.json"), &ck)
	rawKey, e := base64.StdEncoding.DecodeString(ck["private_key_base64"])
	must(e)
	clockKey := ed25519.PrivKey(rawKey)
	pub, e := pv.GetPubKey()
	must(e)
	mux := http.NewServeMux()
	mux.HandleFunc("/cut", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST required", 405)
			return
		}
		var req map[string]json.RawMessage
		b, e := io.ReadAll(io.LimitReader(r.Body, 16384))
		if e != nil || json.Unmarshal(b, &req) != nil {
			http.Error(w, "request", 400)
			return
		}
		var deadline int64
		if json.Unmarshal(req["deadline_reference_ns"], &deadline) != nil || deadline <= 0 {
			http.Error(w, "deadline", 400)
			return
		}
		now := time.Now().UnixNano()
		uncertainty := int64(1000000)
		if now-uncertainty < deadline {
			http.Error(w, "deadline not passed", 425)
			return
		}
		body := map[string]any{}
		for k, v := range req {
			body[k] = v
		}
		body["schema"] = "era.appraiser-clock-cut.v1"
		body["address_hex"] = hex.EncodeToString(pub.Address())
		body["reference_time_lower_ns"] = now - uncertainty
		body["reference_time_upper_ns"] = now + uncertainty
		encoded, e := json.Marshal(body)
		if e != nil {
			http.Error(w, "encoding", 400)
			return
		}
		sig, e := clockKey.Sign(append([]byte("ERA-CLOCK-CUT1\x00"), encoded...))
		if e != nil {
			http.Error(w, "signature", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"body": body, "signature_hex": hex.EncodeToString(sig)})
	})
	server := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", int(m["base_port"].(float64))+idx*10+3), Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if e := server.ListenAndServe(); e != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, e)
		}
	}()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	server.Close()
	must(n.Stop())
	n.Wait()
}
func bytesLeaf(x []byte) []byte {
	if len(x) == 0 {
		return nil
	}
	b, e := (&gogotypes.BytesValue{Value: x}).Marshal()
	must(e)
	return b
}
func export(rpc, txfile, out string) {
	b, e := os.ReadFile(txfile)
	must(e)
	client, e := rpchttp.New(rpc, "/websocket")
	must(e)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	res, e := client.BroadcastTxCommit(ctx, b)
	var height int64
	if e != nil {
		// A transport timeout does not establish transaction rejection.
		// Recover only from actual indexed inclusion of these exact bytes.
		original := e
		for ctx.Err() == nil {
			found, lookup := client.Tx(ctx, types.Tx(b).Hash(), true)
			if lookup == nil {
				if found.TxResult.Code != 0 || !bytes.Equal(found.Tx, b) {
					panic("indexed transaction is different or rejected")
				}
				height = found.Height
				fmt.Fprintf(os.Stderr, "Recovered committed transaction after RPC error: %v\n", original)
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if height == 0 {
			panic(original)
		}
	} else {
		if res.CheckTx.Code != 0 || res.TxResult.Code != 0 {
			panic(fmt.Sprintf("rejected: %+v", res))
		}
		height = res.Height
	}
	commit, e := client.Commit(ctx, &height)
	must(e)
	block, e := client.Block(ctx, &height)
	must(e)
	validators, e := client.Validators(ctx, &height, nil, nil)
	must(e)
	vs := types.NewValidatorSet(validators.Validators)
	must(vs.VerifyCommit(commit.ChainID, commit.Commit.BlockID, height, commit.Commit))
	h := block.Block.Header
	if len(block.Block.Txs) != 1 || !bytes.Equal(block.Block.Txs[0], b) {
		panic("single transaction inclusion mismatch")
	}
	v, e := h.Version.Marshal()
	must(e)
	t, e := gogotypes.StdTimeMarshal(h.Time)
	must(e)
	bid := h.LastBlockID.ToProto()
	last, e := bid.Marshal()
	must(e)
	chain, e := (&gogotypes.StringValue{Value: h.ChainID}).Marshal()
	must(e)
	hb, e := (&gogotypes.Int64Value{Value: h.Height}).Marshal()
	must(e)
	leaves := [][]byte{v, chain, hb, t, last, bytesLeaf(h.LastCommitHash), bytesLeaf(h.DataHash), bytesLeaf(h.ValidatorsHash), bytesLeaf(h.NextValidatorsHash), bytesLeaf(h.ConsensusHash), bytesLeaf(h.AppHash), bytesLeaf(h.LastResultsHash), bytesLeaf(h.EvidenceHash), bytesLeaf(h.ProposerAddress)}
	hexes := []string{}
	for _, l := range leaves {
		hexes = append(hexes, hex.EncodeToString(l))
	}
	sigs := []map[string]any{}
	for _, s := range commit.Commit.Signatures {
		if s.BlockIDFlag != types.BlockIDFlagCommit {
			continue
		}
		sigs = append(sigs, map[string]any{"address_hex": hex.EncodeToString(s.ValidatorAddress), "timestamp_seconds": s.Timestamp.Unix(), "timestamp_nanos": s.Timestamp.Nanosecond(), "signature_hex": hex.EncodeToString(s.Signature)})
	}
	proof := map[string]any{"schema": "era.comet-finality.v1", "chain_id": h.ChainID, "height": height, "round": commit.Commit.Round, "block_hash_hex": hex.EncodeToString(block.BlockID.Hash), "part_set_total": block.BlockID.PartSetHeader.Total, "part_set_hash_hex": hex.EncodeToString(block.BlockID.PartSetHeader.Hash), "header_leaves_hex": hexes, "transaction_hex": hex.EncodeToString(b), "signatures": sigs}
	write(out, proof)
}
func main() {
	mode := flag.String("mode", "", "init, node, submit")
	root := flag.String("root", "", "committee root")
	home := flag.String("home", "", "node home")
	chain := flag.String("chain", "era-session-lab", "chain ID")
	base := flag.Int("base-port", 27600, "loopback ports")
	python := flag.String("python", "python3", "checker interpreter")
	checker := flag.String("checker", "", "deterministic checker")
	profile := flag.String("profile", "", "accepted profile")
	rpc := flag.String("rpc", "http://127.0.0.1:27600", "RPC")
	tx := flag.String("tx", "", "transaction")
	out := flag.String("out", "", "proof output")
	flag.Parse()
	_ = ed25519.KeyType
	switch *mode {
	case "init":
		initialise(*root, *chain, *base)
	case "node":
		runNode(*home, *python, *checker, *profile)
	case "submit":
		export(*rpc, *tx, *out)
	default:
		panic("unknown mode")
	}
}
