use std::{fs::File, io::Read, path::PathBuf};

use clap::Parser;
use eyre::{Context, bail};
use flate2::read::ZlibDecoder;
use log::info;
use object::{Object, ObjectSection};

#[derive(Parser)]
struct Args {
  /// Path to the .deb file to operate on
  deb_path: PathBuf,
  /// Whether to pretty-print the json output
  #[arg(short, long)]
  pretty_print: bool,
}

// Unfortunately there are a lot of stacked lifetimes in this code (because the two archive formats at play
// both lend out entries to their constituents).
// This means this is difficult to break down into smaller functions or smaller loops.
// I did try. Sorry.
fn main() -> eyre::Result<()> {
  let args = Args::parse();
  env_logger::init();

  let file = std::fs::File::open(args.deb_path)?;
  let mut ar = ar::Archive::new(file);

  while let Some(ar_entry) = ar.next_entry() {
    let ar_entry = ar_entry?;
    if let Some(mut data_tar_file) = check_decompress_data_tar(ar_entry)? {
      let mut data_tarchive = tar::Archive::new(&mut data_tar_file);
      for tar_entry in data_tarchive.entries()? {
        let mut tar_entry = tar_entry?;
        match check_entry_for_auditable_metadata(&mut tar_entry) {
          // this was some other random file
          Ok(None) => {}
          Ok(Some(meta)) => {
            print!("{}: ", meta.path.display());
            match &meta.audit_metadata {
              MetadataType::None => print!("(no metadata)"),
              // `Value` should never error on serialization, so we don't need ctx messages here
              MetadataType::Success(v) => {
                if args.pretty_print {
                  serde_json::to_writer_pretty(std::io::stdout(), v)?;
                } else {
                  serde_json::to_writer(std::io::stdout(), v)?;
                }
              }
              MetadataType::Malformed(err) => print!("(malformed: {})", err),
            }
            println!();
          }
          Err(oh_no) => return Err(oh_no),
        }
      }
      return Ok(());
    }
  }

  Ok(())
}

struct AuditMetadata {
  /// Path to the file recognized by `object`
  path: PathBuf,
  /// If there was a `.dep-v0` in it, here it is decoded.
  audit_metadata: MetadataType,
}

enum MetadataType {
  None,
  Success(serde_json::Value),
  Malformed(eyre::Report),
}

/// Scrub through a file in a .deb, check if it's the data.tar.???, and return a decompressing
/// reader of the files.
///
/// Does not actually perform the decompression due to lifetime weirdness I can't figure out.
fn check_decompress_data_tar<'a>(
  entry: ar::Entry<'a, File>,
) -> eyre::Result<Option<Box<dyn Read + 'a>>> {
  // First find the data.tar.??? in the deb file
  let path = entry.header().identifier();
  info!("in .deb file, found {}", String::from_utf8_lossy(path));
  let decompressor: Box<dyn Read> = match path {
    b"data.tar.gz" => Box::new(flate2::read::GzDecoder::new(entry)) as _,
    b"data.tar.xz" => Box::new(xz::read::XzDecoder::new(entry)) as _,
    b"data.tar.zst" => Box::new(
      zstd::Decoder::new(entry)
        .context("found data.tar.zst but could not read it as zstd compression")?,
    ) as _,
    b"data.tar.bz2" => Box::new(bzip2::read::BzDecoder::new(entry)) as _,
    b"data.tar.lzma" => Box::new(
      lzma::read(entry).context("found data.tar.lzma but could not read it as lzma compression")?,
    ) as _,
    // Uncompressed
    b"data.tar" => Box::new(entry) as _,
    oh_no if oh_no.starts_with(b"data.tar") => {
      bail!(
        "found a data file with unknown extension: {}",
        String::from_utf8_lossy(path)
      )
    }
    // Some other file that isn't important.
    _ => return Ok(None),
  };

  Ok(Some(decompressor))
}

/// Check a file in `data.tar.???` to see if it has any auditable metadata.
///
/// This is not "really" generic over R, however the concrete type of R is a nightmare,
/// so I'm doing this to save some typing.
fn check_entry_for_auditable_metadata<R: Read>(
  entry: &mut tar::Entry<R>,
) -> eyre::Result<Option<AuditMetadata>> {
  let entry_bytes = {
    let mut it = Vec::new();
    entry
      .read_to_end(&mut it)
      .context("Failed to read bytes from an entry in data.tar.???")?;
    it
  };
  let Ok(obj) = object::File::parse(entry_bytes.as_slice()) else {
    // Failing to read an object file is not a fatal error, there's non-exe files in here
    return Ok(None);
  };

  let path = entry
    .path()
    .context("somehow could not read a path in the data.tar")?
    .into_owned();

  let Some(section) = obj.section_by_name(".dep-v0") else {
    info!("found an executable with no .dep-v0");
    return Ok(Some(AuditMetadata {
      path,
      // Successfully find nothing
      audit_metadata: MetadataType::None,
    }));
  };

  // Although the data is compressed, I suppose it doesn't have the kind of metadata `object` needs
  // to automatically decompress it.
  let compressed_data = section
    .compressed_data()
    .context("found .dep-v0, but could not read the section")?;
  let uncompressed_data = ZlibDecoder::new(compressed_data.data);
  let mb_json =
    serde_json::from_reader(uncompressed_data).context("found .dep-v0, but had malformed json");
  let audit_metadata = match mb_json {
    Ok(it) => MetadataType::Success(it),
    Err(ono) => MetadataType::Malformed(ono),
  };

  Ok(Some(AuditMetadata {
    path,
    audit_metadata,
  }))
}
