#include "pch.h"
#include "VpnTask.h"
#include "VpnTask.g.cpp"

namespace winrt::YtFlowVpnTask::implementation
{
    VpnTask::VpnTask()
    {
        std::call_once(PluginInstanceOnce, [] {
            void* pluginAbi{};
            winrt::check_hresult(CreateVpnPlugIn(&pluginAbi));
            if (!pluginAbi) throw winrt::hresult_error(E_FAIL);
            winrt::attach_abi(PluginInstance, pluginAbi);
        });
    }
    void VpnTask::Run(winrt::Windows::ApplicationModel::Background::IBackgroundTaskInstance const& taskInstance)
    {
        winrt::Windows::Networking::Vpn::VpnChannel::ProcessEventAsync(PluginInstance, taskInstance.TriggerDetails());
    }
}
