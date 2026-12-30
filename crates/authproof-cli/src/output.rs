//! Panic-free stdout and stderr writes for CLI commands.

use std::io::{self, Write};

use crate::error::CliError;

/// Write raw text to stdout, treating a closed pipe as successful completion.
pub fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut stdout = io::stdout().lock();
    write_stream(&mut stdout, text)
}

/// Write one line of text to stdout, treating a closed pipe as success.
pub fn stdout_line(text: &str) -> Result<(), CliError> {
    write_stdout(&format!("{text}\n"))
}

/// Write one diagnostic line to stderr on a best-effort basis.
///
/// Why: a failure to report an error must never turn into a panic that masks
/// the original diagnostic or corrupts a structured-output exit code.
pub fn stderr_line(text: &str) {
    let mut stderr = io::stderr().lock();
    let _ = stderr
        .write_all(text.as_bytes())
        .and_then(|()| stderr.write_all(b"\n"))
        .and_then(|()| stderr.flush());
}

fn write_stream<W: Write>(writer: &mut W, text: &str) -> Result<(), CliError> {
    match writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.flush())
    {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(source) => Err(CliError::OutputWrite { source }),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use super::write_stream;
    use crate::error::CliError;

    struct FailingWriter {
        kind: io::ErrorKind,
    }

    impl Write for FailingWriter {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.kind, "simulated write failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn broken_pipe_is_treated_as_success() {
        let mut writer = FailingWriter {
            kind: io::ErrorKind::BrokenPipe,
        };
        assert!(write_stream(&mut writer, "data").is_ok());
    }

    #[test]
    fn other_write_errors_surface_structured_output_error() {
        let mut writer = FailingWriter {
            kind: io::ErrorKind::PermissionDenied,
        };
        assert!(matches!(
            write_stream(&mut writer, "data"),
            Err(CliError::OutputWrite { .. })
        ));
    }
}
