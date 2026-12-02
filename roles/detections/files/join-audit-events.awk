# Turn `ausearch --raw` output into the format the Wazuh agent sends: all
# records of one audit event on one line, joined by a single space. Records
# of an event share the msg=audit(<timestamp>:<serial>) ID and arrive
# consecutively. Any \x1D enrichment separator inside a record is left alone.
# Run with LC_ALL=C so awk treats the bytes as opaque.
{
  if (match($0, /msg=audit\([0-9.]+:[0-9]+\)/)) {
    id = substr($0, RSTART, RLENGTH)
  } else {
    id = ""
  }
  if (event != "" && id != current) {
    print event
    event = ""
  }
  event = (event == "") ? $0 : event " " $0
  current = id
}
END {
  if (event != "") print event
}
