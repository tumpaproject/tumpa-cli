use std::{io, path::Path, time::Duration};
use zeroize::Zeroizing;

#[cfg(unix)]
pub(crate) fn request(path: &Path, line: &str, timeout: Duration) -> io::Result<Zeroizing<String>> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(line.as_bytes())?;
    let mut response = Zeroizing::new(String::new());
    BufReader::new(stream).read_line(&mut response)?;
    Ok(response)
}

#[cfg(windows)]
pub(crate) fn request(path: &Path, line: &str, timeout: Duration) -> io::Result<Zeroizing<String>> {
    // SSH signing can invoke this synchronous callback from a Tokio worker.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async { tokio::time::timeout(timeout, exchange(path, line)).await? })
            })
            .join()
            .map_err(|_| io::Error::other("agent client thread panicked"))?
    })
}

#[cfg(windows)]
async fn exchange(path: &Path, line: &str) -> io::Result<Zeroizing<String>> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

    let mut pipe = loop {
        match ClientOptions::new().open(path) {
            Ok(pipe) => break pipe,
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(err) => return Err(err),
        }
    };
    super::windows::verify_owner(&pipe)?;
    pipe.write_all(line.as_bytes()).await?;
    let mut response = Zeroizing::new(String::new());
    BufReader::new(pipe).read_line(&mut response).await?;
    Ok(response)
}
