#include <cstring>
#include <iostream>

#include <ligetron/vm/wasm/plugins/wasip1_plugin.hpp>
#include <util/log.hpp>

namespace ligero::vm::wasm::plugins {

using namespace std::string_literals;

wasip1_plugin::wasip1_plugin(execution_context& ctx,
                             const std::vector<std::vector<u8>>& args,
                             const std::unordered_set<int>& private_indices)
    : ctx_(ctx), rand_(1145141919), args_(args),
      private_indices_(private_indices) {
    call_lookup_table_ = {
        {"args_get", &wasip1_plugin::args_get},
        {"args_sizes_get", &wasip1_plugin::args_sizes_get},
        // { "clock_time_get",        &wasip1_plugin::undefined              },
        {"environ_get", &wasip1_plugin::environ_get},
        {"environ_sizes_get", &wasip1_plugin::environ_sizes_get},
        // { "fd_close",              &wasip1_plugin::undefined              },
        // { "fd_fdstat_get",         &wasip1_plugin::undefined              },
        // { "fd_filestat_get",       &wasip1_plugin::undefined              },
        // { "fd_prestat_dir_name",   &wasip1_plugin::undefined              },
        // { "fd_prestat_get",        &wasip1_plugin::undefined              },
        {"fd_read", &wasip1_plugin::fd_read},
        // { "fd_readdir",            &wasip1_plugin::undefined              },
        // { "fd_seek",               &wasip1_plugin::undefined              },
        {"fd_write", &wasip1_plugin::fd_write},
        // { "path_filestat_get",     &wasip1_plugin::undefined              },
        // { "path_open",             &wasip1_plugin::undefined              },
        {"proc_exit", &wasip1_plugin::proc_exit},
        {"random_get", &wasip1_plugin::random_get},
    };
}

std::string_view wasip1_plugin::name() const { return module_name; }

void wasip1_plugin::initialize() {}
void wasip1_plugin::destroy() {}

std::function<exec_result()> wasip1_plugin::get_handle(std::string_view name) {
    return [this, name]() -> exec_result {
        return std::invoke(call_lookup_table_[name], this);
    };
}

exec_result wasip1_plugin::args_sizes_get() {
    u32 size_ptr  = ctx_.stack_pop().as_u32();
    u32 count_ptr = ctx_.stack_pop().as_u32();

    u32 argc = args_.size();
    ctx_.memory_store(count_ptr, argc);

    u32 buffer_size = 0;
    for (const auto& arg : args_) {
        buffer_size += arg.size();
    }
    ctx_.memory_store(size_ptr, buffer_size);

    // std::cout << "set argc: mem[" << count_ptr << "] = " << argc << std::endl
    //           << "set argv: mem[" << size_ptr << "] = " << buffer_size
    //           << std::endl;

    ctx_.stack_push(0);
    return exec_ok();
}

exec_result wasip1_plugin::args_get() {
    u32 argv_buffer = ctx_.stack_pop().as_u32();
    u32 argv        = ctx_.stack_pop().as_u32();

    // std::cout << "buf: " << argv_buffer << "argv: " << argv << std::endl;

    address_t addr       = ctx_.current_module().memaddrs[0];
    memory_instance& mem = ctx_.store().memorys[addr];

    for (int i = 0; i < args_.size(); i++) {
        ctx_.memory_store(argv, argv_buffer);
        argv += sizeof(u32);

        std::memcpy(ctx_.memory_data().data() + argv_buffer,
                    args_[i].data(),
                    args_[i].size());

        // std::cout << "argv[" << i << "] = " << argv_buffer << std::endl;

        if (private_indices_.contains(i)) {
            mem.mark_secret_closed(argv_buffer, argv_buffer + args_[i].size());
        } else {
            // TODO: assert public input
        }

        argv_buffer += args_[i].size();
    }

    ctx_.stack_push(0);
    return exec_ok();
}

exec_result wasip1_plugin::environ_sizes_get() {
    u32 size_ptr  = ctx_.stack_pop().as_u32();
    u32 count_ptr = ctx_.stack_pop().as_u32();

    u32 environ_count = 0;
    u32 environ_size  = 0;

    for (char **env = environ; *env != nullptr; ++env) {
        ++environ_count;
        environ_size += std::strlen(*env) + 1; // include null terminator

        // std::cout << "environ[" << environ_count << "]: " << *env <<
        // std::endl;
    }

    ctx_.memory_store(count_ptr, environ_count);
    ctx_.memory_store(size_ptr, environ_size);

    ctx_.stack_push(0);
    return exec_ok();
}

exec_result wasip1_plugin::environ_get() {
    u32 environ_buffer = ctx_.stack_pop().as_u32();
    u32 environ_ptr    = ctx_.stack_pop().as_u32();

    for (char **env = environ; *env != nullptr; ++env) {
        ctx_.memory_store(environ_ptr, environ_buffer);
        environ_ptr += sizeof(u32);

        std::strcpy(reinterpret_cast<char *>(ctx_.memory_data().data() +
                                             environ_buffer),
                    *env);
        environ_buffer += std::strlen(*env) + 1; // include null terminator
    }

    ctx_.stack_push(0);
    return exec_ok();
}

exec_result wasip1_plugin::fd_read() {
    u32 nread_ptr = ctx_.stack_pop().as_u32();
    u32 iovec_len = ctx_.stack_pop().as_u32();
    u32 iovec_ptr = ctx_.stack_pop().as_u32();
    u32 fd        = ctx_.stack_pop().as_u32();

    auto *mem  = ctx_.memory_data().data();
    u32 *nread = reinterpret_cast<u32 *>(mem + nread_ptr);

    struct iovec iovec[iovec_len];
    wasi_iovec *iov = reinterpret_cast<wasi_iovec *>(mem + iovec_ptr);

    for (size_t i = 0; i < iovec_len; i++) {
        iovec[i].iov_base = static_cast<void *>(mem + iov[i].ptr);
        iovec[i].iov_len  = iov[i].len;
    }

    s32 read_byte = readv(fd, iovec, iovec_len);
    assert(read_byte != 0);

    ctx_.stack_push(read_byte == -1 ? errno : 0);

    *nread = static_cast<u32>(read_byte);
    return exec_ok();
}

exec_result wasip1_plugin::fd_write() {
    u32 nwrite_ptr = ctx_.stack_pop().as_u32();
    u32 iovec_len  = ctx_.stack_pop().as_u32();
    u32 iovec_ptr  = ctx_.stack_pop().as_u32();
    u32 fd         = ctx_.stack_pop().as_u32();

    auto *mem   = ctx_.memory_data().data();
    u32 *nwrite = reinterpret_cast<u32 *>(mem + nwrite_ptr);

    struct iovec iovec[iovec_len];
    wasi_iovec *iov = reinterpret_cast<wasi_iovec *>(mem + iovec_ptr);

    for (size_t i = 0; i < iovec_len; i++) {
        iovec[i].iov_base = static_cast<void *>(mem + iov[i].ptr);
        iovec[i].iov_len  = iov[i].len;
    }

    s32 written = writev(fd, iovec, iovec_len);
    assert(written != 0);

    ctx_.stack_push(written == -1 ? errno : 0);

    *nwrite = static_cast<u32>(written);
    return exec_ok();
}

exec_result wasip1_plugin::proc_exit() {
    auto code = ctx_.stack_pop();

    int errc = 1;
    if (code.is_val()) {
        errc = static_cast<int>(code.as_numeric().as_u32());
    } else {
        LIGERO_LOG_ERROR << "Unexpected non-value error code: "
                         << code.to_string();
    }
    return exec_exit{.exit_code = errc};
}

exec_result wasip1_plugin::random_get() {
    u32 buf_len = ctx_.stack_pop().as_u32();
    u32 buf_ptr = ctx_.stack_pop().as_u32();

    u8 *buf = ctx_.memory_data().data() + buf_ptr;

    std::uniform_int_distribution<> dist(0, 255);
    auto gen = [&] { return static_cast<u8>(dist(rand_)); };
    std::generate(buf, buf + buf_len, gen);

    ctx_.stack_push(0);
    return exec_ok();
}

// TODO: Implement get_handle if needed.
// auto wasip1_plugin::get_handle(std::string_view name) { ... }

} // namespace ligero::vm::wasm::plugins
