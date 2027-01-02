//go:build k3sm_flag_pod_connect

/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/duration"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	"k3sm.io/apis/connect/wire"

	"k3sm.io/k3sm/pkg/connect"
)

// The usage text of the command is one constant of every build, so it does not list
// a verb that only some builds have.
func init() {
	topVerbs = append(topVerbs, topVerb{name: "connect", mark: verbOpen, hidden: true, run: exitCode(runConnect)})
}

// connectUsage is `k3sm connect --help`.
const connectUsage = `Usage:
  k3sm connect open <pod> --kind terminal [-n <ns>] [-c <container>] [--name <session>] -- <command> [args...]
                                 open a session in a pod and print its name
  k3sm connect attach <session> [-n <ns>] [--input] [--take <seat>] [--label <text>]
                                 attach to a session and show its output
  k3sm connect list [-n <ns> | -A]
                                 list sessions (also: ls)
  k3sm connect end <session> [-n <ns>]
                                 end a session and forget it

A session is a program that keeps running in a pod while clients come and go. Its
name is <pod>.<container>.<session>, as open prints it. It ends with its command,
with its container, when nobody was attached for its idle time, or with 'end'.

'attach' only shows the session unless --input is given. One client at a time holds
the seat of a session and types: --input takes the seat when it is free, and --take
writer takes it from whoever holds it. Press ctrl-] to detach while typing, and
ctrl-c while watching. Either leaves the session running.

Every command takes --kubeconfig <file>; without it the cluster is the one that
'k3sm kubectl' talks to. The namespace is "default" unless -n names another.

Exit codes: 0 done or detached; 1 failed; 2 usage. 'attach' exits with the code of
the session's command when that ends.
`

// sessionClient is the part of the connect API that the verb uses.
type sessionClient interface {
	Open(ctx context.Context, namespace string, s *connectv1alpha1.PodSession) (*connectv1alpha1.PodSession, error)
	List(ctx context.Context, namespace string) (*connectv1alpha1.PodSessionList, error)
	End(ctx context.Context, namespace, name string) error
	Attach(ctx context.Context, namespace, name string, o *connectv1alpha1.PodSessionAttachOptions) (connect.MessageConn, error)
}

// connectEnv is what the verb touches, so a test can fake it.
type connectEnv struct {
	// clients returns the API's client and a reader of pods for a kubeconfig, ""
	// for the cluster of `k3sm kubectl`.
	clients func(kubeconfig string) (sessionClient, podGetter, error)
	// terminal makes the terminal ready for typing and returns what it types and
	// its sizes. restore undoes it. All are nil or do nothing without a terminal.
	terminal func(ctx context.Context) (in io.Reader, sizes <-chan wire.Size, restore func(), err error)
	now      func() time.Time
	stdout   io.Writer
	stderr   io.Writer
}

// podGetter reads one pod.
type podGetter func(ctx context.Context, namespace, name string) (*corev1.Pod, error)

func runConnect(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	return runConnectWith(ctx, args, connectEnv{
		clients: func(kubeconfig string) (sessionClient, podGetter, error) { return connectClients(kubeconfig, stderr) },
		terminal: func(ctx context.Context) (io.Reader, <-chan wire.Size, func(), error) {
			return typingTerminal(ctx, os.Stdin)
		},
		now:    time.Now,
		stdout: stdout,
		stderr: stderr,
	})
}

// connectClients builds the verb's clients. The server's warnings go to stderr.
func connectClients(kubeconfig string, stderr io.Writer) (sessionClient, podGetter, error) {
	cfg, err := cliRESTConfig("k3sm connect", kubeconfig)
	if err != nil {
		return nil, nil, err
	}
	cfg = rest.CopyConfig(cfg)
	cfg.WarningHandler = rest.NewWarningWriter(stderr, rest.WarningWriterOptions{})
	c, err := connect.NewClient(cfg)
	if err != nil {
		return nil, nil, err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("build kubernetes client: %w", err)
	}
	return c, func(ctx context.Context, namespace, name string) (*corev1.Pod, error) {
		return cs.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
	}, nil
}

// errConnectUsage reports arguments that say nothing to do. Its text was printed.
var errConnectUsage = errors.New("usage")

// connectVerbs is the verb's commands by name.
var connectVerbs = map[string]func(context.Context, []string, connectEnv) (int, error){
	"open":   connectOpen,
	"attach": connectAttach,
	"list":   connectList,
	"ls":     connectList,
	"end":    connectEnd,
}

func runConnectWith(ctx context.Context, args []string, env connectEnv) int {
	if len(args) == 0 {
		fmt.Fprint(env.stderr, connectUsage)
		return 2
	}
	if slices.Contains([]string{"-h", "--help", "help"}, args[0]) {
		fmt.Fprint(env.stdout, connectUsage)
		return 0
	}
	run, ok := connectVerbs[args[0]]
	if !ok {
		fmt.Fprintf(env.stderr, "k3sm connect: unknown command %q\n\n%s", args[0], connectUsage)
		return 2
	}
	code, err := run(ctx, args[1:], env)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(env.stdout, connectUsage)
		return 0
	case errors.Is(err, errConnectUsage):
		return 2
	case err != nil:
		fmt.Fprintf(env.stderr, "k3sm connect %s: %v\n", args[0], err)
		return 1
	}
	return code
}

// connectFlags is the flag set of one command, with what all of them take.
type connectFlags struct {
	*flag.FlagSet
	namespace, kubeconfig string
}

func newConnectFlags(name string) *connectFlags {
	f := &connectFlags{FlagSet: flag.NewFlagSet("k3sm connect "+name, flag.ContinueOnError)}
	f.SetOutput(io.Discard) // parse says what is wrong, once
	f.StringVar(&f.namespace, "n", "default", "the namespace")
	f.StringVar(&f.namespace, "namespace", "default", "the namespace")
	f.StringVar(&f.kubeconfig, "kubeconfig", "", "the kubeconfig file")
	return f
}

// parse reads flags that may stand before and after the arguments, of which there
// must be want. It prints what is wrong to stderr.
func (f *connectFlags) parse(args []string, want int, stderr io.Writer) ([]string, error) {
	var positional []string
	for {
		if err := f.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, f.misuse(stderr, err.Error())
		}
		if f.NArg() == 0 {
			break
		}
		positional = append(positional, f.Arg(0))
		args = f.Args()[1:]
	}
	if len(positional) != want {
		return nil, f.misuse(stderr, fmt.Sprintf("takes %d arguments, not %d", want, len(positional)))
	}
	return positional, nil
}

func (f *connectFlags) misuse(stderr io.Writer, why string) error {
	fmt.Fprintf(stderr, "%s: %s (see k3sm connect --help)\n", f.Name(), why)
	return errConnectUsage
}

func connectOpen(ctx context.Context, args []string, env connectEnv) (int, error) {
	// What follows "--" is the session's command, flags of its own included.
	var command []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, command = args[:i], args[i+1:]
	}
	f := newConnectFlags("open")
	var kind, container, name string
	f.StringVar(&kind, "kind", "", "the kind of session")
	f.StringVar(&container, "c", "", "the container")
	f.StringVar(&container, "container", "", "the container")
	f.StringVar(&name, "name", "", "the session's own name")
	positional, err := f.parse(args, 1, env.stderr)
	if err != nil {
		return 0, err
	}
	spec := connectv1alpha1.PodSessionSpec{Kind: kind, PodName: positional[0]}
	switch kind {
	case "":
		return 0, f.misuse(env.stderr, "--kind is required, and terminal is one")
	case wire.KindTerminal:
		if len(command) == 0 {
			return 0, f.misuse(env.stderr, "a terminal needs a command after --")
		}
		spec.Terminal = &connectv1alpha1.TerminalSpec{Command: command}
	default:
		return 0, f.misuse(env.stderr, fmt.Sprintf("this k3sm knows no kind %q", kind))
	}

	sessions, pods, err := env.clients(f.kubeconfig)
	if err != nil {
		return 0, err
	}
	if container == "" {
		pod, err := pods(ctx, f.namespace, spec.PodName)
		if err != nil {
			return 0, err
		}
		if container = defaultContainer(pod); container == "" {
			return 0, fmt.Errorf("pod %s has no container", spec.PodName)
		}
		if len(pod.Spec.Containers) > 1 {
			fmt.Fprintf(env.stderr, "using container %q; -c names another\n", container)
		}
	}
	spec.Container = container
	s := &connectv1alpha1.PodSession{Spec: spec}
	if name != "" {
		if s.Name, err = wire.SessionName(spec.PodName, container, name); err != nil {
			return 0, err
		}
	}
	opened, err := sessions.Open(ctx, f.namespace, s)
	if err != nil {
		return 0, err
	}
	fmt.Fprintln(env.stdout, opened.Name)
	return 0, nil
}

// defaultContainer is the container that kubectl would choose, "" when there is none.
func defaultContainer(pod *corev1.Pod) string {
	named := pod.Annotations["kubectl.kubernetes.io/default-container"]
	for _, c := range pod.Spec.Containers {
		if c.Name == named {
			return named
		}
	}
	if len(pod.Spec.Containers) == 0 {
		return ""
	}
	return pod.Spec.Containers[0].Name
}

func connectAttach(ctx context.Context, args []string, env connectEnv) (int, error) {
	f := newConnectFlags("attach")
	o := connectv1alpha1.PodSessionAttachOptions{AttachmentID: rand.Text()}
	f.BoolVar(&o.Input, "input", false, "type into the session")
	f.StringVar(&o.Seat, "take", "", "take the seat from whoever holds it")
	f.StringVar(&o.Label, "label", "", "how the other clients see this one")
	positional, err := f.parse(args, 1, env.stderr)
	if err != nil {
		return 0, err
	}
	switch {
	case o.Seat != "":
		o.Input, o.SeatClaim = true, connectv1alpha1.SeatClaimTake
	case o.Input:
		o.Seat, o.SeatClaim = wire.SeatWriter, connectv1alpha1.SeatClaimIfFree
	}
	sessions, _, err := env.clients(f.kubeconfig)
	if err != nil {
		return 0, err
	}
	conn, err := sessions.Attach(ctx, f.namespace, positional[0], &o)
	if err != nil {
		return 0, err
	}
	cfg := connect.StreamConfig{
		AttachmentID: o.AttachmentID,
		Output:       env.stdout,
		// A terminal that is ready for typing starts a line only where it is told to.
		Notice: func(text string) { fmt.Fprintf(env.stderr, "\r\n[k3sm: %s]\r\n", text) },
	}
	if o.Input {
		in, sizes, restore, err := env.terminal(ctx)
		if err != nil {
			_ = conn.Close() // the terminal's error says more
			return 0, err
		}
		defer restore()
		cfg.Input, cfg.Sizes = in, sizes
	}
	end, err := connect.Stream(ctx, conn, cfg)
	if err != nil {
		return 0, err
	}
	if end.Detached {
		cfg.Notice("detached; the session goes on")
	}
	return end.ExitCode, nil
}

func connectList(ctx context.Context, args []string, env connectEnv) (int, error) {
	f := newConnectFlags("list")
	var all bool
	f.BoolVar(&all, "A", false, "every namespace")
	f.BoolVar(&all, "all-namespaces", false, "every namespace")
	if _, err := f.parse(args, 0, env.stderr); err != nil {
		return 0, err
	}
	sessions, _, err := env.clients(f.kubeconfig)
	if err != nil {
		return 0, err
	}
	namespace := f.namespace
	if all {
		namespace = metav1.NamespaceAll
	}
	l, err := sessions.List(ctx, namespace)
	if err != nil {
		return 0, err
	}
	if len(l.Items) == 0 {
		fmt.Fprintln(env.stderr, "no sessions")
		return 0, nil
	}
	w := tabwriter.NewWriter(env.stdout, 0, 8, 3, ' ', 0)
	header := []string{"NAME", "KIND", "POD", "NODE", "PHASE", "ATTACHED", "AGE"}
	if all {
		header = slices.Insert(header, 0, "NAMESPACE")
	}
	fmt.Fprintln(w, strings.Join(header, "\t"))
	for _, s := range l.Items {
		row := []string{
			s.Name, s.Spec.Kind, s.Spec.PodName, s.Status.NodeName, string(s.Status.Phase),
			fmt.Sprint(s.Status.Attachments), duration.HumanDuration(env.now().Sub(s.CreationTimestamp.Time)),
		}
		if all {
			row = slices.Insert(row, 0, s.Namespace)
		}
		fmt.Fprintln(w, strings.Join(row, "\t"))
	}
	return 0, w.Flush()
}

func connectEnd(ctx context.Context, args []string, env connectEnv) (int, error) {
	f := newConnectFlags("end")
	positional, err := f.parse(args, 1, env.stderr)
	if err != nil {
		return 0, err
	}
	sessions, _, err := env.clients(f.kubeconfig)
	if err != nil {
		return 0, err
	}
	if err := sessions.End(ctx, f.namespace, positional[0]); err != nil {
		return 0, err
	}
	fmt.Fprintf(env.stdout, "ended %s\n", positional[0])
	return 0, nil
}
