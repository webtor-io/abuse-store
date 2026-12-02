{{ if .AnyExempt }}EXEMPT: an infohash marked exempt below was reviewed and exempted; the report was NOT added to the stoplist for it.

{{ end }}{{ if .AnyOverridden }}OVERRIDDEN: an exemption was overridden by an immediate ban; the infohash marked below blocks again and its data is purged.

{{ end }}{{ .Abuse.Description }}

Notice ID: {{ .Abuse.NoticeID }}
{{ range .Hashes }}Infohash:  {{ .Infohash }}{{ if .Exempt }} (exempt){{ else if .Escalated }} (already in the stoplist; stored again as {{ KindName $.Abuse.Kind }}){{ else if .Existed }} (already in the stoplist){{ end }}{{ if .Overridden }} (its exemption overridden by this immediate ban){{ end }}{{ if .Advanced }} (its scheduled purge replaced by this immediate one){{ end }}
{{ end }}Filename:  {{ .Abuse.Filename }}
Work:      {{ .Abuse.Work }}
Cause:     {{ .Abuse.Cause | CauseName }}
Email:     {{ .Abuse.Email }}{{ if .Confirmed }} (confirmed: the reporter opened the link mailed to it){{ end }}
{{ if or .Abuse.ReporterName .Abuse.GoodFaith .Abuse.Authorized }}Name:      {{ .Abuse.ReporterName }}
Statement: {{ if .Abuse.GoodFaith }}yes{{ else }}NO{{ end }}, the use is not authorized by the owner, its agent or the law (good faith)
Statement: {{ if .Abuse.Authorized }}yes{{ else }}NO{{ end }}, the reporter owns the work or is authorized to act for its owner
{{ end }}{{ if .NotBlocked }}
NOT BLOCKED: {{ .NotBlocked }}; this report was mailed only.
If it is CSAM, ban it as CSAM on the admin port (ban-hash.sh BAN_KIND=CSAM).
{{ else if IsCSAMReport .Abuse }}{{ if and .Added (not .PurgeNow) }}
Access was closed at once: the block is already in place. The report is not verified.
Data purge: waits until {{ .Abuse.PurgeAfter.UTC.Format "2006-01-02 15:04 UTC" }}, for the review. Before then:
  if it is CSAM, ban it as CSAM on the admin port (ban-hash.sh BAN_KIND=CSAM): the data is purged at once, and it can no longer be exempted;
  if it is not, exempt it on the admin port (abuse-store-client exempt --hash <hash> --reason "..."): the block lifts, and the purge never goes out.
A manual metadata backfill run in the meantime can still remove the data.
An infohash already in the stoplist keeps the schedule of its earlier notice, and exempting it would lift its earlier ban too.
{{ else }}{{ if and .PurgeNow (not .AllExempt) }}
Data purge: immediate, sent with this notice.
{{ end }}
If it is CSAM, ban it as CSAM on the admin port (ban-hash.sh BAN_KIND=CSAM).
{{ end }}{{ else if IsIllegal .Abuse }}{{ if and .PurgeNow (not .AllExempt) }}
Data purge: immediate, sent with this notice.
{{ else if .Added }}
Data purge: the automatic purge waits until {{ .Abuse.PurgeAfter.UTC.Format "2006-01-02 15:04 UTC" }}. The block is already in place.
Setting exempt on the row or deleting it before then cancels it:
  UPDATE abuse SET exempt = true WHERE infohash = '<hash>';
A manual metadata backfill run in the meantime can still remove the data.
An infohash already in the stoplist keeps the schedule of its earlier notice.
{{ end }}{{ end }}
