package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/urfave/cli"
	pb "github.com/webtor-io/abuse-store/proto"
	"google.golang.org/grpc"
)

func main() {
	err := newApp().Run(os.Args)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func newApp() *cli.App {
	app := cli.NewApp()
	app.Name = "abuse-store-cli"
	app.Usage = "interacts with abuse store"
	app.Version = "0.0.1"
	app.Flags = []cli.Flag{
		cli.StringFlag{
			Name:  "host, H",
			Usage: "listening host",
			Value: "",
		},
		cli.IntFlag{
			Name:  "port, P",
			Usage: "listening port",
			Value: 50051,
		},
		cli.StringFlag{
			Name:  "info-hash, hash, ha",
			Usage: "info hash",
		},
	}

	app.Commands = []cli.Command{
		{
			Name:    "push",
			Aliases: []string{"ps"},
			Usage:   "pushes abuse to the store",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "work, w",
					Usage: "Infringed work (required)",
				},
				cli.StringFlag{
					Name:  "filename, file, f",
					Usage: "Infringed file (empty by default)",
				},
				cli.StringFlag{
					Name:  "infohash, hash, ha",
					Usage: "Infringed torrent infohash (required)",
				},
				cli.StringFlag{
					Name:  "email, mail",
					Usage: "Rightholder notify email (empty by default)",
				},
				cli.StringFlag{
					Name:  "description, desc, d",
					Usage: "Description of DMCA abuse (empty by default)",
				},
				cli.StringFlag{
					Name:  "fingerprint, fp",
					Usage: "hex content fingerprint of the payload; ask torrent-store for it. Without it the ban covers only this infohash, not re-uploads under other names",
				},
				cli.StringFlag{
					Name:  "notice-id, id",
					Usage: "ID of DMCA abuse (uuid by default)",
				},
				cli.StringFlag{
					Name:  "started-at, st",
					Usage: "Start time of abusive activity, RFC 3339 or unix seconds (current time by default)",
				},
				cli.StringFlag{
					Name:  "subject, subj",
					Usage: "Subject (\"Abuse notice <id>\" by default)",
				},
				cli.StringSliceFlag{
					Name:  "extra-hash",
					Usage: "Another infohash named by the same notice; repeat for more",
				},
				cli.BoolFlag{
					Name:  "purge-now",
					Usage: "Purge the data at once instead of after the server's purge delay, overriding any exemption; honoured on the admin port only (-P 50052 through a port-forward to the pod)",
				},
				cli.StringFlag{
					Name:  "source",
					Usage: "Where the notice came from: form or mail",
					Value: "form",
				},
				cli.StringFlag{
					Name:  "cause",
					Usage: "illegal, malware, app_error, question, csam_report or intimate_image",
					Value: "illegal",
				},
				cli.StringFlag{
					Name:  "reporter-name",
					Usage: "Reporter's name (with --good-faith and --authorized, what a takedown notice from the form needs under --form-confirm)",
				},
				cli.BoolFlag{
					Name:  "good-faith",
					Usage: "The reporter states in good faith that the use is not authorized",
				},
				cli.BoolFlag{
					Name:  "authorized",
					Usage: "The reporter states they own the work or are authorized to act for its owner",
				},
				cli.StringFlag{
					Name:  "kind",
					Usage: "Ban kind: csam, risk_class, csam_report, copyright, intimate_image, malware or other (empty: the server decides from --cause)",
				},
				cli.StringFlag{
					Name:  "risk-class",
					Usage: "Risk class name, with --kind risk_class (normalized by the server)",
				},
				cli.StringFlag{
					Name:  "actor",
					Usage: "Who decided, for the journal (empty by default)",
				},
			},
			Action: func(c *cli.Context) error {
				addr := fmt.Sprintf("%s:%d", c.GlobalString("host"), c.GlobalInt("port"))
				conn, err := grpc.Dial(addr, grpc.WithInsecure())
				if err != nil {
					return err
				}
				defer conn.Close()
				cl := pb.NewAbuseStoreClient(conn)

				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				fp, err := parseFingerprint(c.String("fingerprint"))
				if err != nil {
					return err
				}
				var kind int32
				if k := c.String("kind"); k != "" {
					var ok bool
					if kind, ok = pb.Kind_value["KIND_"+strings.ToUpper(k)]; !ok {
						return fmt.Errorf("kind %q is not csam, risk_class, csam_report, copyright, intimate_image, malware or other", k)
					}
				}
				source, ok := pb.PushRequest_Source_value[strings.ToUpper(c.String("source"))]
				if !ok {
					return fmt.Errorf("source %q is not form or mail", c.String("source"))
				}
				cause, ok := pb.PushRequest_Cause_value[strings.ToUpper(c.String("cause"))]
				if strings.EqualFold(c.String("cause"), "illegal") {
					cause, ok = int32(pb.PushRequest_ILLEGAL_CONTENT), true
				}
				if !ok {
					return fmt.Errorf("cause %q is not illegal, malware, app_error, question, csam_report or intimate_image", c.String("cause"))
				}
				var startedAt int64
				if v := strings.TrimSpace(c.String("started-at")); v != "" {
					if startedAt, err = strconv.ParseInt(v, 10, 64); err != nil {
						t, perr := time.Parse(time.RFC3339, v)
						if perr != nil {
							return fmt.Errorf("started-at %q is neither RFC 3339 nor unix seconds", v)
						}
						startedAt = t.Unix()
					}
				}
				r, err := cl.Push(ctx, &pb.PushRequest{
					Fingerprint:     fp,
					Work:            c.String("work"),
					Filename:        c.String("filename"),
					Infohash:        c.String("infohash"),
					ExtraInfohashes: c.StringSlice("extra-hash"),
					Email:           c.String("email"),
					Description:     c.String("description"),
					NoticeId:        c.String("notice-id"),
					Subject:         c.String("subject"),
					StartedAt:       startedAt,
					PurgeNow:        c.Bool("purge-now"),
					Source:          pb.PushRequest_Source(source),
					Cause:           pb.PushRequest_Cause(cause),
					ReporterName:    c.String("reporter-name"),
					GoodFaith:       c.Bool("good-faith"),
					Authorized:      c.Bool("authorized"),
					Kind:            pb.Kind(kind),
					RiskClass:       c.String("risk-class"),
					Actor:           c.String("actor"),
				})
				if err != nil {
					return err
				}
				if r.GetConfirmationSent() {
					fmt.Println("Held until the reporter confirms it: the link was mailed to them")
					return nil
				}
				fmt.Println("Done")

				return nil
			},
		},
		{
			Name:    "check",
			Aliases: []string{"ch"},
			Usage:   "pulls torrent from the store",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "fingerprint, fp",
					Usage: "hex content fingerprint; blocks if this payload is banned under any infohash",
				},
				cli.StringFlag{
					Name:  "infohash, hash, ha",
					Usage: "info hash of the torrent file",
				},
			},
			Action: func(c *cli.Context) error {
				addr := fmt.Sprintf("%s:%d", c.GlobalString("host"), c.GlobalInt("port"))
				conn, err := grpc.Dial(addr, grpc.WithInsecure())
				if err != nil {
					return err
				}
				defer conn.Close()
				cl := pb.NewAbuseStoreClient(conn)

				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				var checkFP []byte
				if h := strings.TrimSpace(c.String("fingerprint")); h != "" {
					d, derr := hex.DecodeString(h)
					if derr != nil || len(d) != sha256.Size {
						return fmt.Errorf("fingerprint %q must be %d hex-encoded bytes", h, sha256.Size)
					}
					checkFP = d
				}
				r, err := cl.Check(ctx, &pb.CheckRequest{
					Infohash:    c.String("infohash"),
					Fingerprint: checkFP,
				})
				if err != nil {
					return err
				}
				fmt.Println(r.Exists)

				return nil
			},
		},
		{
			Name:  "confirm",
			Usage: "confirms a form notice held under --form-confirm, with the token of its link (the t parameter); prints the status and the number of infohashes",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "token",
					Usage: "the t parameter of the confirmation link",
				},
			},
			Action: func(c *cli.Context) error {
				addr := fmt.Sprintf("%s:%d", c.GlobalString("host"), c.GlobalInt("port"))
				conn, err := grpc.Dial(addr, grpc.WithInsecure())
				if err != nil {
					return err
				}
				defer conn.Close()
				cl := pb.NewAbuseStoreClient(conn)

				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				r, err := cl.Confirm(ctx, &pb.ConfirmRequest{Token: c.String("token")})
				if err != nil {
					return err
				}
				fmt.Println(r.GetStatus(), r.GetHashes())

				return nil
			},
		},
		{
			Name:  "exempt",
			Usage: "exempts an infohash whose ban is still in its review window; prints the rows changed. Admin port only (-P 50052 through a port-forward to the pod)",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "infohash, hash, ha",
					Usage: "info hash of the torrent",
				},
				cli.StringFlag{
					Name:  "reason",
					Usage: "why, for the server log and the letter to support",
				},
				cli.StringFlag{
					Name:  "actor",
					Usage: "Who decided, for the journal (empty by default)",
				},
			},
			Action: func(c *cli.Context) error {
				addr := fmt.Sprintf("%s:%d", c.GlobalString("host"), c.GlobalInt("port"))
				conn, err := grpc.Dial(addr, grpc.WithInsecure())
				if err != nil {
					return err
				}
				defer conn.Close()
				cl := pb.NewAbuseStoreClient(conn)

				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				r, err := cl.Exempt(ctx, &pb.ExemptRequest{
					Infohash: c.String("infohash"),
					Reason:   c.String("reason"),
					Actor:    c.String("actor"),
				})
				if err != nil {
					return err
				}
				fmt.Println(r.Rows)

				return nil
			},
		},
		{
			Name:  "lift",
			Usage: "removes a ban of any kind outright, by infohash or by fingerprint; prints rows, what still blocks the content and whether the data was purged. Admin port only (-P 50052 through a port-forward to the pod)",
			Flags: []cli.Flag{
				cli.StringFlag{
					Name:  "infohash, hash, ha",
					Usage: "info hash of the torrent (this or --fingerprint)",
				},
				cli.StringFlag{
					Name:  "fingerprint, fp",
					Usage: "hex content fingerprint of fingerprint-only rows (this or --infohash)",
				},
				cli.StringFlag{
					Name:  "reason",
					Usage: "why (required by the server), for the journal and the letter to support",
				},
				cli.StringFlag{
					Name:  "actor",
					Usage: "Who decided, for the journal (empty by default)",
				},
			},
			Action: func(c *cli.Context) error {
				fp, err := parseFingerprint(c.String("fingerprint"))
				if err != nil {
					return err
				}
				if (c.String("infohash") == "") == (fp == nil) {
					return fmt.Errorf("exactly one of --infohash and --fingerprint is required")
				}
				addr := fmt.Sprintf("%s:%d", c.GlobalString("host"), c.GlobalInt("port"))
				conn, err := grpc.Dial(addr, grpc.WithInsecure())
				if err != nil {
					return err
				}
				defer conn.Close()
				cl := pb.NewAbuseStoreClient(conn)

				ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
				defer cancel()
				r, err := cl.Lift(ctx, &pb.LiftRequest{
					Infohash:    c.String("infohash"),
					Fingerprint: fp,
					Reason:      c.String("reason"),
					Actor:       c.String("actor"),
				})
				if err != nil {
					return err
				}
				fmt.Println(formatLift(r))

				return nil
			},
		},
	}
	return app
}

// formatLift is the line scripts read after a lift.
func formatLift(r *pb.LiftReply) string {
	kinds := make([]string, 0, len(r.GetStillBlockedKinds()))
	for _, k := range r.GetStillBlockedKinds() {
		kinds = append(kinds, strings.TrimPrefix(k.String(), "KIND_"))
	}
	return fmt.Sprintf("rows=%d still_blocked_rows=%d still_blocked_kinds=%s purged=%t payload_known=%t",
		r.GetRows(), r.GetStillBlockedRows(), strings.Join(kinds, ","), r.GetPurged(), r.GetPayloadKnown())
}

// parseFingerprint decodes a hex sha256; empty input is nil.
func parseFingerprint(s string) ([]byte, error) {
	h := strings.TrimSpace(s)
	if h == "" {
		return nil, nil
	}
	d, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("fingerprint %q is not hex: %w", h, err)
	}
	if len(d) != sha256.Size {
		return nil, fmt.Errorf("fingerprint %q is %d bytes, want %d", h, len(d), sha256.Size)
	}
	return d, nil
}
