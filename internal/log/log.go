package log

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
)

var logfile *os.File
var logSize int
var logger *log.Logger

// trim keeps only the last limit bytes of the log.
func trim(file *os.File, limit int) error {
	info, err := file.Stat()
	if err != nil || info.Size() <= int64(limit) {
		return err
	}
	tail := make([]byte, limit)
	if _, err := file.ReadAt(tail, info.Size()-int64(limit)); err != nil {
		return err
	}
	if _, err := file.WriteAt(tail, 0); err != nil {
		return err
	}
	return file.Truncate(int64(limit))
}

// Init initialises log file and logger.
// The size limit in bytes is applied on startup and on Close.
func Init(dir, filename string, size int) error {
	if size < 0 {
		return fmt.Errorf("negative log size: %d", size)
	}
	// Make sure the path to the logfile exists
	err := os.MkdirAll(dir, os.ModePerm)
	if err != nil {
		return err
	}

	fp := filepath.Join(dir, filename)
	// An append-only handle cannot truncate the file on Windows.
	file, err := os.OpenFile(fp, os.O_RDWR|os.O_CREATE, 0644)
	if err != nil {
		return err
	}

	if err := trim(file, size); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		_ = file.Close()
		return err
	}
	logfile, logSize = file, size

	logger = log.New(logfile, "", 0)
	Write("\n")

	logger.SetFlags(log.Ldate | log.Ltime)
	Write("=== LOGINIT ===")

	return nil
}

// Write writes a string to the log file if there is an initialized logger.
// Depending on the number of arguments, Write behaves like Print or Printf,
// the first argument must always be a string.
func Write(fmtstr string, args ...interface{}) {
	if logger == nil {
		return
	}
	logger.Printf(fmtstr, args...)
}

// ShowWrite writes a string to Stdout and passes
// the arguments on to the log Writer function.
func ShowWrite(fmtstr string, args ...interface{}) {
	fmt.Printf(fmtstr, args...)
	fmt.Println() // Append newline to stdout
	Write(fmtstr, args...)
}

// Close trims and closes the log file, errors are ignored.
func Close() {
	if logfile == nil {
		return
	}

	Write("=== LOGEND ===")
	_ = trim(logfile, logSize)

	_ = logfile.Close()
	logfile = nil
}
