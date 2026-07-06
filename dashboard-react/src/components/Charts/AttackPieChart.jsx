import React from 'react';
import BaseChart from './BaseChart';

const AttackPieChart = ({ data }) => {
    return (
        <BaseChart 
            title="Attack Distribution" 
            type="pie" 
            data={{ 
                labels: data.labels, 
                datasets: [{ data: data.values }] 
            }} 
        />
    );
};

export default AttackPieChart;
