package media

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const envelope = "http://schemas.xmlsoap.org/soap/envelope/"

type actionSpec struct {
	name          string
	input, output []string
}

var directory = []actionSpec{
	{"Browse", []string{"ObjectID", "BrowseFlag", "Filter", "StartingIndex", "RequestedCount", "SortCriteria"}, []string{"Result", "NumberReturned", "TotalMatches", "UpdateID"}},
	{"GetSearchCapabilities", nil, []string{"SearchCaps"}},
	{"GetSortCapabilities", nil, []string{"SortCaps"}},
	{"GetSystemUpdateID", nil, []string{"Id"}},
}
var connection = []actionSpec{
	{"GetProtocolInfo", nil, []string{"Source", "Sink"}},
	{"GetCurrentConnectionIDs", nil, []string{"ConnectionIDs"}},
	{"GetCurrentConnectionInfo", []string{"ConnectionID"}, []string{"RcsID", "AVTransportID", "ProtocolInfo", "PeerConnectionManager", "PeerConnectionID", "Direction", "Status"}},
}

func scpd(cm bool) string {
	actions := directory
	if cm {
		actions = connection
	}
	var list, table strings.Builder
	for _, a := range actions {
		fmt.Fprintf(&list, "<action><name>%s</name><argumentList>", a.name)
		for i, fields := range [][]string{a.input, a.output} {
			direction := []string{"in", "out"}[i]
			for _, k := range fields {
				name := "A_ARG_TYPE_" + k
				kind := "string"
				switch k {
				case "StartingIndex", "RequestedCount", "NumberReturned", "TotalMatches", "UpdateID", "Id":
					kind = "ui4"
				case "RcsID", "ConnectionID", "AVTransportID", "PeerConnectionID":
					kind = "i4"
				}
				if k == "Id" {
					name = "SystemUpdateID"
				}
				fmt.Fprintf(&list, "<argument><name>%s</name><direction>%s</direction><relatedStateVariable>%s</relatedStateVariable></argument>", k, direction, name)
				fmt.Fprintf(&table, `<stateVariable sendEvents="no"><name>%s</name><dataType>%s</dataType>`, name, kind)
				if k == "BrowseFlag" {
					table.WriteString("<allowedValueList><allowedValue>BrowseMetadata</allowedValue><allowedValue>BrowseDirectChildren</allowedValue></allowedValueList>")
				}
				table.WriteString("</stateVariable>")
			}
		}
		list.WriteString("</argumentList></action>")
	}
	return header + `<scpd xmlns="urn:schemas-upnp-org:service-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><actionList>` + list.String() + "</actionList><serviceStateTable>" + table.String() + "</serviceStateTable></scpd>"
}
func soapEnvelope(payload string) string {
	return header + `<s:Envelope xmlns:s="` + envelope + `" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>` + payload + "</s:Body></s:Envelope>"
}
func soapError(w http.ResponseWriter, r *http.Request, code int, message string) {
	fault := fmt.Sprintf(`<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>%s</errorDescription></UPnPError></detail></s:Fault>`, code, esc(message))
	asXML(w, r, 500, soapEnvelope(fault))
}
func (s *server) soap(w http.ResponseWriter, r *http.Request) {
	cm := r.URL.Path == "/control/cm"
	spec, urn := directory, directoryURN
	if cm {
		spec, urn = connection, connectionURN
	}
	action := strings.Trim(strings.TrimSpace(r.Header.Get("SOAPAction")), `"`)
	payload, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<10))
	if e != nil {
		http.Error(w, "too large", 413)
		return
	}
	var msg struct {
		XMLName xml.Name `xml:"http://schemas.xmlsoap.org/soap/envelope/ Envelope"`
		Body    struct {
			Commands []browseInput `xml:",any"`
		} `xml:"http://schemas.xmlsoap.org/soap/envelope/ Body"`
	}
	dec := xml.NewDecoder(bytes.NewReader(payload))
	if dec.Decode(&msg) != nil || len(msg.Body.Commands) != 1 {
		soapError(w, r, 402, "Invalid Args")
		return
	}
	in := msg.Body.Commands[0]
	name := in.XMLName.Local
	allowed := false
	for _, v := range spec {
		if v.name == name && in.XMLName.Space == urn && action == urn+"#"+name {
			allowed = true
		}
	}
	if !allowed {
		soapError(w, r, 401, "Invalid Action")
		return
	}
	rev := uint32(s.data.Snapshot().Revision) + s.files.ChangeID()
	var contents string
	switch name {
	case "GetSearchCapabilities":
		contents = "<SearchCaps></SearchCaps>"
	case "GetSortCapabilities":
		contents = "<SortCaps>dc:title</SortCaps>"
	case "GetSystemUpdateID":
		contents = "<Id>" + strconv.FormatUint(uint64(rev), 10) + "</Id>"
	case "GetProtocolInfo":
		contents = "<Source>" + esc(protocols()) + "</Source><Sink></Sink>"
	case "GetCurrentConnectionIDs":
		contents = "<ConnectionIDs>0</ConnectionIDs>"
	case "GetCurrentConnectionInfo":
		if in.Connection != 0 {
			soapError(w, r, 706, "Invalid connection reference")
			return
		}
		contents = `<RcsID>-1</RcsID><AVTransportID>-1</AVTransportID><ProtocolInfo>http-get:*:*:*</ProtocolInfo><PeerConnectionManager></PeerConnectionManager><PeerConnectionID>-1</PeerConnectionID><Direction>Output</Direction><Status>OK</Status>`
	case "Browse":
		if in.Flag != "BrowseDirectChildren" && in.Flag != "BrowseMetadata" {
			soapError(w, r, 402, "Invalid Args")
			return
		}
		if in.Sort != "" && in.Sort != "+dc:title" && in.Sort != "-dc:title" {
			soapError(w, r, 709, "Unsupported sort criteria")
			return
		}
		contents, e = s.browse(r, in, rev)
		if e != nil {
			soapError(w, r, 701, "No Such Object")
			return
		}
	}
	w.Header().Set("EXT", "")
	asXML(w, r, 200, soapEnvelope(`<u:`+name+`Response xmlns:u="`+urn+`">`+contents+"</u:"+name+"Response>"))
}
