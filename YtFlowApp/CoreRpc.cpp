#include "pch.h"
#include "CoreRpc.h"

#include <tinycbor/cbor.h>

#include "VectorBuffer.h"

using namespace nlohmann;
using namespace winrt;
using namespace Windows::Networking;
using namespace Sockets;
using namespace Windows::Storage::Streams;

namespace winrt::YtFlowApp::implementation
{
    using concurrency::task;

    const char *RpcException::what() const throw()
    {
        return msg.data();
    }

    bool RpcPluginInfo::operator==(RpcPluginInfo const &that) const
    {
        return id == that.id && hashcode == that.hashcode;
    }

    IAsyncAction CoreRpc::Connect()
    {
        m_socket.Control().NoDelay(true);
        auto const port = Windows::Storage::ApplicationData::Current()
                              .LocalSettings()
                              .Values()
                              .TryLookup(L"YTFLOW_CORE_RPC_PORT")
                              .try_as<hstring>()
                              .value_or(hstring{});
        if (port.empty()) throw hresult_error(E_FAIL);
        co_await m_socket.ConnectAsync(HostName{L"127.0.0.1"}, port);
    }

    void CoreRpc::Close() const noexcept
    {
        if (!m_closed.exchange(true))
        {
            try { m_socket.Close(); } catch (...) {}
        }
    }

    task<std::vector<uint8_t>> CoreRpc::ReadChunk(IInputStream stream)
    {
        DataReader const reader{std::move(stream)};
        reader.ByteOrder(ByteOrder::BigEndian);
        uint32_t readLen{4};
        while (readLen > 0)
        {
            auto const len = co_await reader.LoadAsync(readLen);
            if (len == 0)
            {
                RpcException ex;
                ex.msg = "RPC EOF";
                throw std::move(ex);
            }
            readLen -= len;
        }
        uint32_t const chunkSize{reader.ReadUInt32()};
        if (!chunkSize || chunkSize > 4 * 1024 * 1024) throw hresult_invalid_argument();
        while (readLen < chunkSize)
        {
            auto const len = co_await reader.LoadAsync(chunkSize - readLen);
            if (len == 0)
            {
                RpcException ex;
                ex.msg = "RPC EOF";
                throw std::move(ex);
            }
            readLen += len;
        }
        std::vector<uint8_t> ret(chunkSize);
        reader.ReadBytes(ret);
        reader.DetachStream();
        reader.Close();
        co_return ret;
    }

    task<std::vector<RpcPluginInfo>> CoreRpc::CollectAllPluginInfo(
        std::shared_ptr<std::map<uint32_t, uint32_t>> hashcodes) const &
    {
        // Encode before suspension. A Release build must run all encoder calls.
        auto require = [](CborError result) {
            if (result != CborNoError) throw hresult_invalid_argument();
        };
        // Use tinycbor instead of nlohmann/json here because the latter does
        // not support using a non-string value as key.
        CborEncoder enc, mainMapEnc, cMapEnc, hashMapEnc;
        std::vector<uint8_t> reqData(hashcodes->size() * 10 + 16);
        cbor_encoder_init(&enc, reqData.data() + 4, reqData.size() - 4, 0);
        require(cbor_encoder_create_map(&enc, &mainMapEnc, 1));
        {
            require(cbor_encode_text_string(&mainMapEnc, "c", 1));
            require(cbor_encoder_create_map(&mainMapEnc, &cMapEnc, 1));
            {
                require(cbor_encode_text_string(&cMapEnc, "h", 1));
                require(cbor_encoder_create_map(&cMapEnc, &hashMapEnc, hashcodes->size()));
                for (auto const &[k, v] : *hashcodes)
                {
                    require(cbor_encode_int(&hashMapEnc, k));
                    require(cbor_encode_int(&hashMapEnc, v));
                }
                require(cbor_encoder_close_container(&cMapEnc, &hashMapEnc));
            }
            require(cbor_encoder_close_container(&mainMapEnc, &cMapEnc));
        }
        require(cbor_encoder_close_container(&enc, &mainMapEnc));
        auto const reqDataLen{cbor_encoder_get_buffer_size(&enc, reqData.data() + 4)};

        reqData.resize(reqDataLen + 4);
        auto res = co_await Exchange(std::move(reqData));
        co_return res.at("d").get<std::vector<RpcPluginInfo>>();
    }

    task<std::vector<uint8_t>> CoreRpc::SendRequestToPlugin(uint32_t pluginId, std::string_view func,
                                                            std::vector<uint8_t> params) const &
    {
        auto reqDoc = json::object();
        auto &plugin = reqDoc["p"];
        plugin["id"] = pluginId;
        plugin["fn"] = std::string(func);
        plugin["p"] = json::binary_t{std::move(params)};
        auto data = json::to_cbor(reqDoc);
        data.insert(data.begin(), 4, uint8_t{});
        auto res = co_await Exchange(std::move(data));
        co_return std::vector<uint8_t>(res.at("d").get_binary());
    }

    task<json> CoreRpc::Exchange(std::vector<uint8_t> request) const
    {
        auto const lock = m_ioLock;
        auto const guard = co_await lock->scoped_lock_async();
        if (Closed()) throw hresult_canceled();
        auto const size = request.size() - 4;
        if (!size || size > 4 * 1024 * 1024) throw hresult_invalid_argument();
        for (size_t i = 0; i < 4; ++i) request[i] = static_cast<uint8_t>(size >> (24 - 8 * i));
        auto buffer = winrt::make<VectorBuffer>(std::move(request));
        auto const length = static_cast<uint32_t>(size + 4);
        get_self<VectorBuffer>(buffer)->m_length = length;
        json response;
        try
        {
            auto output = m_socket.OutputStream();
            auto const written = co_await output.WriteAsync(buffer);
            if (written != length || !(co_await output.FlushAsync())) throw hresult_error(E_FAIL);
            auto bytes = co_await ReadChunk(m_socket.InputStream());
            response = json::from_cbor(bytes);
        }
        catch (...)
        {
            // A partial frame invalidates the socket before the next waiter runs.
            Close();
            throw;
        }
        if (response.at("c") != "Ok")
        {
            RpcException error;
            error.msg = response.value("e", std::string("RPC rejected"));
            throw error;
        }
        co_return response;
    }
}
