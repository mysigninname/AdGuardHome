#pragma once

#include <QByteArray>
#include <QFile>
#include <QList>
#include <QString>

#include <archive.h>
#include <archive_entry.h>

namespace TestArchive {
struct Entry {
    QByteArray path;
    QByteArray contents;
    bool link = false;
};

inline QByteArray elf()
{
    QByteArray data(64, '\0');
    data.replace(0, 4, QByteArray("\x7f" "ELF", 4));
    data[4] = 2;
    data[5] = 1;
    data[6] = 1;
    data[16] = 2;
    data[18] = 62;
    data[20] = 1;
    data[52] = 64;
    return data;
}

inline bool make(const QString &path, const QList<Entry> &entries, bool gzip = true)
{
    auto *writer = archive_write_new();
    if (!writer)
        return false;
    bool ok = (!gzip || archive_write_add_filter_gzip(writer) == ARCHIVE_OK)
        && archive_write_set_format_pax_restricted(writer) == ARCHIVE_OK
        && archive_write_open_filename(writer, QFile::encodeName(path).constData()) == ARCHIVE_OK;
    for (const Entry &item : entries) {
        if (!ok)
            break;
        auto *entry = archive_entry_new();
        if (!entry) {
            ok = false;
            break;
        }
        archive_entry_set_pathname(entry, item.path.constData());
        archive_entry_set_perm(entry, 0755);
        if (item.link) {
            archive_entry_set_filetype(entry, AE_IFLNK);
            archive_entry_set_symlink(entry, "elsewhere");
            archive_entry_set_size(entry, 0);
        } else {
            archive_entry_set_filetype(entry, AE_IFREG);
            archive_entry_set_size(entry, item.contents.size());
        }
        ok = archive_write_header(writer, entry) == ARCHIVE_OK;
        if (ok && !item.link)
            ok = archive_write_data(writer, item.contents.constData(), item.contents.size()) == item.contents.size();
        archive_entry_free(entry);
    }
    if (archive_write_close(writer) != ARCHIVE_OK)
        ok = false;
    archive_write_free(writer);
    return ok;
}
}
