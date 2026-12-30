package runner

import (
	"bufio"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"golang.org/x/exp/slices"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/utils/structs"
)

// outputTempPattern is the name of the temporary files with the results
const outputTempPattern = ".naabu-output-*"

// Result contains the result for a host
type Result struct {
	Host       string    `json:"host,omitempty" csv:"host"`
	IP         string    `json:"ip,omitempty" csv:"ip"`
	Port       int       `json:"port,omitempty" csv:"port"`
	Protocol   string    `json:"protocol,omitempty" csv:"protocol"`
	TLS        bool      `json:"tls,omitempty" csv:"tls"`
	IsCDNIP    bool      `json:"cdn,omitempty" csv:"cdn"`
	CDNName    string    `json:"cdn-name,omitempty" csv:"cdn-name"`
	TimeStamp  time.Time `json:"timestamp,omitempty" csv:"timestamp"`
	MacAddress string    `json:"mac_address,omitempty" csv:"mac_address"`

	// TODO: flattening fields should be fully reworked to reuse nested structs
	// just add the service flat structure
	DeviceType  string `json:"device_type,omitempty"`
	ExtraInfo   string `json:"extra_info,omitempty"`
	HighVersion string `json:"high_version,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	LowVersion  string `json:"low_version,omitempty"`
	Method      string `json:"method,omitempty"`
	Name        string `json:"name,omitempty"`
	OSType      string `json:"os_type,omitempty"`
	Product     string `json:"product,omitempty"`
	Proto       string `json:"proto,omitempty"`
	RPCNum      string `json:"rpc_num,omitempty"`
	ServiceFP   string `json:"service_fp,omitempty"`
	Tunnel      string `json:"tunnel,omitempty"`
	Version     string `json:"version,omitempty"`
	Confidence  int    `json:"confidence,omitempty"`
}

// TODO:
// - Many structures like the following one appears redundant and to complicate the codebase
// - Dynamic fields filtering seems to be out of scope of the tool, complicating output handling
type jsonResult struct {
	Host       string    `json:"host,omitempty" csv:"host"`
	IP         string    `json:"ip,omitempty" csv:"ip"`
	IsCDNIP    bool      `json:"cdn,omitempty" csv:"cdn"`
	CDNName    string    `json:"cdn-name,omitempty" csv:"cdn-name"`
	TimeStamp  time.Time `json:"timestamp,omitempty" csv:"timestamp"`
	Port       int       `json:"port"`
	Protocol   string    `json:"protocol"`
	TLS        bool      `json:"tls"`
	MacAddress string    `json:"mac_address,omitempty" csv:"mac_address"`

	// TODO: flattening fields should be fully reworked to reuse nested structs
	// just add the service flat structure
	DeviceType  string `json:"device_type,omitempty"`
	ExtraInfo   string `json:"extra_info,omitempty"`
	HighVersion string `json:"high_version,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	LowVersion  string `json:"low_version,omitempty"`
	Method      string `json:"method,omitempty"`
	Name        string `json:"name,omitempty"`
	OSType      string `json:"os_type,omitempty"`
	Product     string `json:"product,omitempty"`
	Proto       string `json:"proto,omitempty"`
	RPCNum      string `json:"rpc_num,omitempty"`
	ServiceFP   string `json:"service_fp,omitempty"`
	Tunnel      string `json:"tunnel,omitempty"`
	Version     string `json:"version,omitempty"`
	Confidence  int    `json:"confidence,omitempty"`
}

func (r *Result) JSON(excludedFields []string) ([]byte, error) {
	data := jsonResult{}
	data.TimeStamp = r.TimeStamp
	if r.Host != r.IP {
		data.Host = r.Host
	}
	data.IP = r.IP
	data.IsCDNIP = r.IsCDNIP
	data.CDNName = r.CDNName
	data.Port = r.Port
	data.Protocol = r.Protocol
	data.TLS = r.TLS
	data.MacAddress = r.MacAddress

	// copy the service fields
	data.DeviceType = r.DeviceType
	data.ExtraInfo = r.ExtraInfo
	data.HighVersion = r.HighVersion
	data.Hostname = r.Hostname
	data.LowVersion = r.LowVersion
	data.Method = r.Method
	data.Name = r.Name
	data.OSType = r.OSType
	data.Product = r.Product
	data.Proto = r.Proto
	data.RPCNum = r.RPCNum
	data.ServiceFP = r.ServiceFP
	data.Tunnel = r.Tunnel
	data.Version = r.Version
	data.Confidence = r.Confidence

	if len(excludedFields) == 0 {
		return json.Marshal(data)
	}

	filteredMap, err := structs.FilterStructToMap(data, nil, excludedFields)
	if err != nil {
		return nil, err
	}

	return json.Marshal(filteredMap)
}

var NumberOfCsvFieldsErr = errors.New("exported fields don't match csv tags")

// csvColumns returns the fields of Result, in order, that are part of the csv output. They
// can be excluded by their csv tag or, as it's possible with json, by their own name.
func csvColumns(excludedFields []string) []reflect.StructField {
	excluded := func(name string) bool {
		return slices.ContainsFunc(excludedFields, func(field string) bool { return strings.EqualFold(field, name) })
	}

	var columns []reflect.StructField
	ty := reflect.TypeOf(Result{})
	for i := 0; i < ty.NumField(); i++ {
		field := ty.Field(i)
		csvTag := field.Tag.Get("csv")
		if csvTag == "" || excluded(csvTag) || excluded(field.Name) {
			continue
		}
		columns = append(columns, field)
	}
	return columns
}

// CSVHeaders returns the names of the columns, in the same order as CSVFields
func (r *Result) CSVHeaders(excludedFields []string) ([]string, error) {
	var headers []string
	for _, column := range csvColumns(excludedFields) {
		headers = append(headers, column.Tag.Get("csv"))
	}
	return headers, nil
}

// CSVFields returns the values of the columns, in the same order as CSVHeaders
func (r *Result) CSVFields(excludedFields []string) ([]string, error) {
	var fields []string
	vl := reflect.ValueOf(*r)
	for _, column := range csvColumns(excludedFields) {
		fields = append(fields, fmt.Sprint(vl.FieldByIndex(column.Index).Interface()))
	}
	return fields, nil
}

// WriteHostOutput writes the output list of host ports to an io.Writer
func WriteHostOutput(host string, ports []*port.Port, outputCDN bool, cdnName string, writer io.Writer) error {
	bufwriter := bufio.NewWriter(writer)
	sb := &strings.Builder{}

	for _, p := range ports {
		sb.WriteString(host)
		sb.WriteString(":")
		sb.WriteString(strconv.Itoa(p.Port))
		if outputCDN && cdnName != "" {
			sb.WriteString(" [" + cdnName + "]")
		}
		sb.WriteString("\n")
		_, err := bufwriter.WriteString(sb.String())
		if err != nil {
			_ = bufwriter.Flush()
			return err
		}
		sb.Reset()
	}
	return bufwriter.Flush()
}

// WriteJSONOutput writes the output list of subdomain in JSON to an io.Writer
func WriteJSONOutput(host, ip string, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, excludedFields []string, writer io.Writer) error {
	return WriteJSONOutputWithMac(host, ip, "", ports, outputCDN, isCdn, cdnName, excludedFields, writer)
}

// WriteJSONOutputWithMac writes the output list of subdomain in JSON to an io.Writer with MAC address
func WriteJSONOutputWithMac(host, ip, macAddress string, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, excludedFields []string, writer io.Writer) error {
	result := &Result{
		Host:       host,
		IP:         ip,
		MacAddress: macAddress,
		TimeStamp:  time.Now().UTC(),
	}
	if outputCDN {
		result.IsCDNIP = isCdn
		result.CDNName = cdnName
	}

	for _, p := range ports {
		result.Port = p.Port
		result.Protocol = p.Protocol.String()
		//nolint
		result.TLS = p.TLS

		// copy the service fields
		if p.Service != nil {
			result.DeviceType = p.Service.DeviceType
			result.ExtraInfo = p.Service.ExtraInfo
			result.HighVersion = p.Service.HighVersion
			result.Hostname = p.Service.Hostname
			result.LowVersion = p.Service.LowVersion
			result.Method = p.Service.Method
			result.Name = p.Service.Name
			result.OSType = p.Service.OSType
			result.Product = p.Service.Product
			result.Proto = p.Service.Proto
			result.RPCNum = p.Service.RPCNum
			result.ServiceFP = p.Service.ServiceFP
			result.Tunnel = p.Service.Tunnel
			result.Version = p.Service.Version
			result.Confidence = p.Service.Confidence
		}

		b, err := result.JSON(excludedFields)
		if err != nil {
			return err
		}

		if _, err := writer.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	return nil
}

// WriteCsvOutput writes the output list of subdomain in csv format to an io.Writer
func WriteCsvOutput(host, ip string, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, header bool, excludedFields []string, writer io.Writer) error {
	return WriteCsvOutputWithMac(host, ip, "", ports, outputCDN, isCdn, cdnName, header, excludedFields, writer)
}

// WriteCsvOutputWithMac writes the output list of subdomain in csv format to an io.Writer with MAC address
func WriteCsvOutputWithMac(host, ip, macAddress string, ports []*port.Port, outputCDN bool, isCdn bool, cdnName string, header bool, excludedFields []string, writer io.Writer) error {
	encoder := csv.NewWriter(writer)
	data := &Result{IP: ip, MacAddress: macAddress, TimeStamp: time.Now().UTC(), Port: 0, Protocol: protocol.TCP.String(), TLS: false}
	if host != ip {
		data.Host = host
	}
	if outputCDN {
		data.IsCDNIP = isCdn
		data.CDNName = cdnName
	}
	if header {
		writeCSVHeaders(data, encoder, excludedFields)
	}

	for _, p := range ports {
		data.Port = p.Port
		data.Protocol = p.Protocol.String()
		//nolint
		data.TLS = p.TLS
		writeCSVRow(data, encoder, excludedFields)
	}
	encoder.Flush()
	return nil
}

func writeCSVHeaders(data *Result, writer *csv.Writer, excludedFields []string) {
	headers, err := data.CSVHeaders(excludedFields)
	if err != nil {
		gologger.Error().Msg(err.Error())
		return
	}

	if err := writer.Write(headers); err != nil {
		errMsg := errors.Wrap(err, "Could not write headers")
		gologger.Error().Msg(errMsg.Error())
	}
}

func writeCSVRow(data *Result, writer *csv.Writer, excludedFields []string) {
	rowData, err := data.CSVFields(excludedFields)
	if err != nil {
		gologger.Error().Msg(err.Error())
		return
	}
	if err := writer.Write(rowData); err != nil {
		errMsg := errors.Wrap(err, "Could not write row")
		gologger.Error().Msg(errMsg.Error())
	}
}

// outputFile is the file with the results. Unless it's something else than a regular
// file, such as a named pipe, nobody notices any change to it until it's committed: the
// process might be forced to exit while the results are still being reported.
//
// Until then they are staged in a temporary file, which then replaces the output one. If
// that can't be done without side effects, e.g. because the latter has other links, its
// content is overwritten instead.
type outputFile struct {
	path     string               // links are already resolved
	file     *os.File             // the one being written
	tmpPath  string               // of file, empty if it's not a temporary one
	target   *os.File             // to be overwritten, nil if it has to be replaced instead
	track    func(tmpPath string) // told about tmpPath each time it changes
	writeErr error                // the first one
	closed   bool
}

// createOutputFile creates the file with the results, or replaces the existing one. As
// long as there is a temporary file somebody else might have to remove, its path is the
// last one track was called with.
func createOutputFile(path string, track func(tmpPath string)) (*outputFile, error) {
	o := &outputFile{path: path, track: track}

	target, exists, err := resolveOutputPath(path)
	switch {
	case err != nil:
		// either it's not a regular file or it can't be accessed, let the system decide
		o.file, err = os.Create(path)
	case exists:
		o.path = target
		err = o.stageExisting()
	default:
		o.path = target
		// the permissions are the ones of os.Create
		err = o.createSibling(0666)
	}
	if err != nil {
		return nil, err
	}
	return o, nil
}

// errNotStageable is returned for the output files that can only be written directly
var errNotStageable = errors.New("not a regular file")

// resolveOutputPath returns the path of the regular file that is written by opening the
// given one, following the links, and whether it already exists.
func resolveOutputPath(path string) (target string, exists bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return path, false, nil
	}
	if err != nil {
		return "", false, err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		if !info.Mode().IsRegular() {
			return "", false, errNotStageable
		}
		return path, true, nil
	}

	// Ask the system first: it might refuse to follow links that somebody else created in
	// a shared folder, while nothing prevents them from being read.
	info, err = os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		target, err = resolveDanglingLink(path)
		return target, false, err
	}
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() {
		return "", false, errNotStageable
	}
	target, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", false, err
	}
	// the links to the files of a process, e.g. /dev/stdout, might be outdated
	resolved, err := os.Lstat(target)
	if err != nil {
		return "", false, err
	}
	if !os.SameFile(info, resolved) {
		return "", false, fmt.Errorf("%s is not what %s refers to", target, path)
	}
	return target, true, nil
}

// resolveDanglingLink returns the path of the file that would be created by opening a
// link, or a chain of them, to a missing file. The folder of the latter must exist.
func resolveDanglingLink(path string) (string, error) {
	const maxLinks = 40 // as linux does

	for i := 0; i < maxLinks; i++ {
		link, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		// not joined, that would mistake what precedes ".." for a folder even if it's a link
		dir, name := filepath.Split(link)
		if !filepath.IsAbs(link) {
			dir = filepath.Dir(path) + string(filepath.Separator) + dir
		}
		if dir, err = filepath.EvalSymlinks(dir); err != nil {
			return "", err
		}
		path = filepath.Join(dir, name)

		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return "", fmt.Errorf("%s was just created", path)
		}
	}
	return "", errors.New("too many links")
}

// stageExisting prepares to write the results to an existing file, without changing it
func (o *outputFile) stageExisting() error {
	// It has to be possible to write to the file, even if it's going to be replaced. The
	// flags matter, some systems refuse to open files that somebody else created in a
	// shared folder only if they might be created.
	target, err := os.OpenFile(o.path, os.O_WRONLY|os.O_CREATE|oNoFollow, 0666)
	if err != nil {
		return err
	}
	info, err := target.Stat()
	if err != nil {
		_ = target.Close()
		return err
	}
	if !info.Mode().IsRegular() { // not anymore
		o.file = target
		return nil
	}

	// the other links to the file would still refer to the previous content
	if links, err := countLinks(target); err == nil && links == 1 {
		if err := o.createReplacement(target, info.Mode().Perm()); err == nil {
			_ = target.Close()
			return nil
		}
	}

	// in a shared folder, its permissions must remain the default ones
	o.file, err = os.CreateTemp("", outputTempPattern)
	if err != nil {
		_ = target.Close()
		return err
	}
	o.setTempPath(o.file.Name())
	o.target = target
	return nil
}

// createReplacement creates the temporary file that is going to replace an existing one,
// with the same owner and permissions. There is no temporary file if it fails.
func (o *outputFile) createReplacement(existing *os.File, perm os.FileMode) error {
	// only accessible by the current user until then
	if err := o.createSibling(0600); err != nil {
		return err
	}
	err := copyOwner(o.file, existing)
	if err == nil {
		err = o.file.Chmod(perm)
	}
	if err != nil {
		_ = o.file.Close()
		o.removeTemp()
	}
	return err
}

// createSibling creates the temporary file in the folder of the output one, which is
// required to replace it. Unlike with os.CreateTemp, it's up to the system to restrict
// the permissions according to the umask, that can't be read without changing it.
func (o *outputFile) createSibling(perm os.FileMode) error {
	const attempts = 100

	var err error
	for i := 0; i < attempts; i++ {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return err
		}
		name := strings.Replace(outputTempPattern, "*", hex.EncodeToString(suffix[:]), 1)
		tmpPath := filepath.Join(filepath.Dir(o.path), name)

		var file *os.File
		file, err = os.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, perm)
		if err == nil {
			o.file = file
			o.setTempPath(tmpPath)
			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return err
}

func (o *outputFile) setTempPath(tmpPath string) {
	o.tmpPath = tmpPath
	o.track(tmpPath)
}

// removeTemp removes the temporary file, if any
func (o *outputFile) removeTemp() {
	if o.tmpPath != "" {
		_ = os.Remove(o.tmpPath)
		o.setTempPath("")
	}
}

// Write implements io.Writer
func (o *outputFile) Write(p []byte) (int, error) {
	n, err := o.file.Write(p)
	if err != nil && o.writeErr == nil {
		o.writeErr = err
	}
	return n, err
}

// commit makes the results available. If they are not complete, as it wasn't possible
// to write some of them, the existing file is left untouched. If they are, but it's not
// possible to write them to the output file, the error tells where they are.
func (o *outputFile) commit() error {
	defer o.discard()

	if o.writeErr != nil {
		return fmt.Errorf("incomplete results: %w", o.writeErr)
	}
	if o.target != nil {
		return o.overwrite(o.target, o.file)
	}

	o.closed = true
	if err := o.file.Close(); err != nil {
		return err
	}
	if o.tmpPath == "" {
		return nil
	}
	renameErr := os.Rename(o.tmpPath, o.path)
	if renameErr == nil {
		o.setTempPath("")
		return nil
	}

	// Some files can only be overwritten, e.g. the ones mounted in a container. There is
	// nothing left to wait for, it's not going to be interrupted by a slow OnResult.
	staged, err := os.Open(o.tmpPath)
	if err != nil {
		return errors.Wrap(renameErr, err.Error())
	}
	defer func() { _ = staged.Close() }()
	target, err := os.OpenFile(o.path, os.O_WRONLY|os.O_CREATE|oNoFollow, 0666)
	if err != nil {
		return o.keepTemp(errors.Wrap(renameErr, err.Error()))
	}
	defer func() { _ = target.Close() }()
	return o.overwrite(target, staged)
}

// overwrite replaces the content of the output file with the staged results
func (o *outputFile) overwrite(target, staged *os.File) error {
	// from now on the temporary file might be the only one with all the results, nobody
	// else must remove it
	o.track("")

	err := copyContent(target, staged)
	if err == nil {
		err = target.Close()
	}
	if err != nil {
		return o.keepTemp(err)
	}
	return nil
}

// keepTemp returns err along with the path of the temporary file, which is not going to
// be removed anymore.
func (o *outputFile) keepTemp(err error) error {
	tmpPath := o.tmpPath
	o.setTempPath("")
	return fmt.Errorf("%w (the results are in %s)", err, tmpPath)
}

// discard removes what was written, unless it was committed
func (o *outputFile) discard() {
	if !o.closed {
		o.closed = true
		_ = o.file.Close()
	}
	if o.target != nil {
		_ = o.target.Close()
		o.target = nil
	}
	o.removeTemp()
}

// copyContent replaces the content of a file with the one of another
func copyContent(dst, src *os.File) error {
	for _, file := range []*os.File{src, dst} {
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	written, err := io.Copy(dst, src)
	if err != nil {
		return err
	}
	return dst.Truncate(written)
}
