#include "elf_image.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <stdexcept>
#include <unistd.h>

namespace scdbg {
    namespace {
        void read_symbol_section(Elf *elf, Elf_Scn *scn, const GElf_Shdr &shdr,
                                 std::vector<elf_symbol_entry> &out) {
            if (shdr.sh_entsize == 0) {
                return;
            }
            Elf_Data *data = nullptr;
            while ((data = elf_getdata(scn, data)) != nullptr) {
                if (data->d_buf == nullptr || data->d_size == 0) {
                    continue;
                }
                const std::size_t count = data->d_size / shdr.sh_entsize;
                for (std::size_t i = 0; i < count; ++i) {
                    GElf_Sym sym{};
                    if (gelf_getsym(data, static_cast<int>(i), &sym) == nullptr) {
                        continue;
                    }
                    const char *raw_name = elf_strptr(elf, shdr.sh_link, sym.st_name);
                    elf_symbol_entry entry;
                    entry.type = to_symbol_type(GELF_ST_TYPE(sym.st_info));
                    entry.name = raw_name ? raw_name : "";
                    entry.value = sym.st_value;
                    entry.size = sym.st_size;
                    out.push_back(std::move(entry));
                }
            }
        }

        Elf_Scn *find_section_by_name(Elf *elf, std::size_t shstrndx, const std::string &name,
                                      GElf_Shdr &out_shdr) {
            Elf_Scn *scn = nullptr;
            while ((scn = elf_nextscn(elf, scn)) != nullptr) {
                GElf_Shdr shdr{};
                if (gelf_getshdr(scn, &shdr) == nullptr) {
                    continue;
                }
                const char *sec_name = elf_strptr(elf, shstrndx, shdr.sh_name);
                if (sec_name != nullptr && name == sec_name) {
                    out_shdr = shdr;
                    return scn;
                }
            }
            return nullptr;
        }
    } // namespace

    struct elf_image::impl {
        int fd{-1};
        Elf *elf{nullptr};
        GElf_Ehdr ehdr{};
        std::size_t shstrndx{0};
        bool symbols_loaded{false};
        std::vector<elf_symbol_entry> symbols_cache;
        bool dynsyms_loaded{false};
        std::vector<elf_symbol_entry> dynsyms_cache;

        ~impl() {
            if (elf != nullptr) {
                elf_end(elf);
            }
            if (fd >= 0) {
                ::close(fd);
            }
        }
    };

    elf_image elf_image::open(const std::string &path) {
        if (elf_version(EV_CURRENT) == EV_NONE) {
            throw std::runtime_error("libelf initialization failed");
        }

        const int fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) {
            throw std::runtime_error("cannot open '" + path + "': " + std::strerror(errno));
        }

        auto state = std::make_shared<impl>();
        state->fd = fd;
        state->elf = elf_begin(fd, ELF_C_READ, nullptr);
        if (state->elf == nullptr || elf_kind(state->elf) != ELF_K_ELF) {
            throw std::runtime_error("'" + path + "' is not a valid ELF file");
        }
        if (gelf_getehdr(state->elf, &state->ehdr) == nullptr) {
            throw std::runtime_error("cannot read ELF header for '" + path + "'");
        }
        if (elf_getshdrstrndx(state->elf, &state->shstrndx) != 0) {
            throw std::runtime_error("cannot read section string table index for '" + path + "'");
        }

        elf_image image;
        image.m_impl = std::move(state);
        return image;
    }

    bool elf_image::valid() const {
        return m_impl != nullptr && m_impl->elf != nullptr;
    }

    bool elf_image::is_pie() const {
        return valid() && m_impl->ehdr.e_type == ET_DYN;
    }

    std::uint16_t elf_image::machine() const {
        return valid() ? m_impl->ehdr.e_machine : 0;
    }

    bool elf_image::has_section(const std::string &name) const {
        if (!valid()) {
            return false;
        }
        GElf_Shdr shdr{};
        return find_section_by_name(m_impl->elf, m_impl->shstrndx, name, shdr) != nullptr;
    }

    elf_section_view elf_image::get_section(const std::string &name) const {
        elf_section_view view;
        if (!valid()) {
            return view;
        }
        GElf_Shdr shdr{};
        Elf_Scn *scn = find_section_by_name(m_impl->elf, m_impl->shstrndx, name, shdr);
        if (scn == nullptr) {
            return view;
        }
        Elf_Data *data = elf_getdata(scn, nullptr);
        if (data == nullptr || data->d_buf == nullptr || data->d_size == 0) {
            return view;
        }
        view.addr = shdr.sh_addr;
        view.data = static_cast<const unsigned char *>(data->d_buf);
        view.size = data->d_size;
        return view;
    }

    std::vector<elf_segment_info> elf_image::segments() const {
        std::vector<elf_segment_info> result;
        if (!valid()) {
            return result;
        }
        std::size_t phnum = 0;
        if (elf_getphdrnum(m_impl->elf, &phnum) != 0) {
            return result;
        }
        result.reserve(phnum);
        for (std::size_t i = 0; i < phnum; ++i) {
            GElf_Phdr phdr{};
            if (gelf_getphdr(m_impl->elf, static_cast<int>(i), &phdr) == &phdr) {
                result.push_back(elf_segment_info{phdr.p_type, phdr.p_flags});
            }
        }
        return result;
    }

    const std::vector<elf_symbol_entry> &elf_image::symbols() const {
        static const std::vector<elf_symbol_entry> empty;
        if (!valid()) {
            return empty;
        }
        if (!m_impl->symbols_loaded) {
            Elf_Scn *scn = nullptr;
            while ((scn = elf_nextscn(m_impl->elf, scn)) != nullptr) {
                GElf_Shdr shdr{};
                if (gelf_getshdr(scn, &shdr) == nullptr) {
                    continue;
                }
                if (shdr.sh_type == SHT_SYMTAB || shdr.sh_type == SHT_DYNSYM) {
                    read_symbol_section(m_impl->elf, scn, shdr, m_impl->symbols_cache);
                }
            }
            m_impl->symbols_loaded = true;
        }
        return m_impl->symbols_cache;
    }

    const std::vector<elf_symbol_entry> &elf_image::dynamic_symbols() const {
        static const std::vector<elf_symbol_entry> empty;
        if (!valid()) {
            return empty;
        }
        if (!m_impl->dynsyms_loaded) {
            Elf_Scn *scn = nullptr;
            while ((scn = elf_nextscn(m_impl->elf, scn)) != nullptr) {
                GElf_Shdr shdr{};
                if (gelf_getshdr(scn, &shdr) == nullptr) {
                    continue;
                }
                if (shdr.sh_type == SHT_DYNSYM) {
                    read_symbol_section(m_impl->elf, scn, shdr, m_impl->dynsyms_cache);
                    break;
                }
            }
            m_impl->dynsyms_loaded = true;
        }
        return m_impl->dynsyms_cache;
    }
} // namespace scdbg
