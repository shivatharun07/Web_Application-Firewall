import React from 'react';
import BaseChart from './BaseChart';

const GeoChart = ({ data }) => {
    return (
        <BaseChart 
            title="Top Attack Countries" 
            type="bar" 
            data={{ 
                labels: data.labels, 
                datasets: [{ 
                    label: "Blocked Countries", 
                    data: data.values,
                    backgroundColor: "rgba(231, 76, 60, 0.75)"
                }] 
            }}
            options={{
                indexAxis: "y",
                plugins: { legend: { display: false } },
                scales: {
                    x: { display: false },
                    y: { ticks: { font: { size: 12 } } }
                }
            }} 
        />
    );
};

export default GeoChart;
