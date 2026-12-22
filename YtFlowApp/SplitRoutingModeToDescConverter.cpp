#include "pch.h"
#include "SplitRoutingModeToDescConverter.h"
#include "SplitRoutingModeToDescConverter.g.cpp"

using namespace winrt;
using namespace Windows::Foundation;
using namespace Windows::UI::Xaml::Interop;
using namespace Windows::UI::Text;

namespace winrt::YtFlowApp::implementation
{
    IInspectable SplitRoutingModeToDescConverter::Convert(IInspectable const &value,
                                                          TypeName const &,
                                                          IInspectable const &,
                                                          hstring const &) const
    {
        auto const modeOpt = value.try_as<hstring>();
        if (!modeOpt.has_value())
        {
            return box_value(L"");
        }
        auto const mode = modeOpt.value();

        if (mode == L"all") return box_value(L"未匹配自定义规则的流量默认走代理。连接后可在“路由”页切换到直连。");
        if (mode == L"ilvaite-geoip") return box_value(L"内置 DB-IP 国家库。中国大陆 IP 直连，其他和未知地址走代理。无需下载规则。");
        if (mode == L"whitelist") return box_value(L"下载域名列表和国家库，中国大陆直连，其余走代理。");
        if (mode == L"blacklist") return box_value(L"下载在线规则，匹配的境外网站走代理，其余直连。");
        if (mode == L"overseas") return box_value(L"下载在线规则，匹配的中国大陆网站走代理，其余直连。");
        return nullptr;
    }

    IInspectable SplitRoutingModeToDescConverter::ConvertBack(IInspectable const &,
                                                              TypeName const &,
                                                              IInspectable const &,
                                                              hstring const &) const
    {
        throw hresult_not_implemented();
    }
}
