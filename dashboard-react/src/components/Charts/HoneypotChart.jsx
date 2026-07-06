import React from 'react';
import BaseChart from './BaseChart';

const HoneypotChart = ({ data }) => {
    const chartData = {
        labels: data.labels || [],
        datasets: [{
            label: 'Honeypot Trigger Sources',
            data: data.values || [],
            backgroundColor: [
                'rgba(233, 30, 99, 0.6)',
                'rgba(156, 39, 176, 0.6)',
                'rgba(103, 58, 183, 0.6)',
                'rgba(63, 81, 181, 0.6)',
                'rgba(0, 188, 212, 0.6)',
                'rgba(0, 150, 136, 0.6)',
                'rgba(255, 152, 0, 0.6)',
                'rgba(121, 85, 72, 0.6)'
            ],
            borderColor: [
                'rgba(233, 30, 99, 1)',
                'rgba(156, 39, 176, 1)',
                'rgba(103, 58, 183, 1)',
                'rgba(63, 81, 181, 1)',
                'rgba(0, 188, 212, 1)',
                'rgba(0, 150, 136, 1)',
                'rgba(255, 152, 0, 1)',
                'rgba(121, 85, 72, 1)'
            ],
            borderWidth: 1
        }]
    };

    const options = {
        plugins: {
            legend: { position: 'right' }
        }
    };

    return (
        <BaseChart 
            type="doughnut" 
            data={chartData} 
            options={options} 
            title="Honeypot Detection Stats" 
        />
    );
};

export default HoneypotChart;
